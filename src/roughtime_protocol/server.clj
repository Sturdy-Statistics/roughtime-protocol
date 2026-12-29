(ns roughtime-protocol.server
  (:require
   [roughtime-protocol.srep :as srep]
   [roughtime-protocol.compat :as compat]
   [roughtime-protocol.merkle :as merkle]

   [roughtime-protocol.config :as config]
   [roughtime-protocol.time :as time]
   [roughtime-protocol.util :as u]
   [roughtime-protocol.p384 :as p384]
   [roughtime-protocol.sign :as sign]
   [roughtime-protocol.sig  :as sig]
   [roughtime-protocol.cert :as cert]

   [roughtime-protocol.request :as rq]
   [roughtime-protocol.srv :as srv]
   [roughtime-protocol.response :as rsp]

   [taoensso.truss :refer [have]])
  (:import
   (java.security KeyPair PrivateKey)))

(set! *warn-on-reflection* true)

(defn mint-new-certificate-map
  "Makes a new online keypair and mints DELE certificates compatible with
  different versions of the protocol.  Returns a map with keys
    `:online-prv!!` ↦ online private key
    `:srv` ↦ 32-byte identifier of the long-term public key
    `:validity-micros` ↦ common signing window [start, end) in Unix microseconds
    {every supported version} ↦ DELE cert compatible with that version"
  [^PrivateKey lt-prv!! & {:keys [expires-in-seconds]
                           :or {expires-in-seconds 3600}}]
  (let [^KeyPair online-key (sign/gen-ed25519-kp)
        start (u/now-micros)
        end (+ start (* time/micros-per-second expires-in-seconds))
        issue (fn [v]
                (cert/make-certificate (.getPublic online-key) lt-prv!!
                                       {:version v :mint-micros start :maxt-micros end}))
        ;; Equal timestamps alone do not imply interchangeable signatures.
        groups (group-by (comp (juxt :timestamp :scheme :contexts) compat/profile)
                         config/supported-versions)]
    (into {:online-prv!! (.getPrivate online-key)
           ;; Google and MJD preserve the latest start. Whole-second drafts
           ;; round down MAXT and therefore set the earliest deadline.
           :validity-micros [start (* time/micros-per-second (time/micros->seconds end))]
           :srv (-> lt-prv!! sign/private-key->public-key sign/public-key->raw-pub32 srv/srv-value)}
          (for [versions (vals groups)
                :let [certificate (issue (first versions))]
                v versions]
            [v certificate]))))

(defn mint-p384-certificate-map
  "Issue one experimental P-384 delegation. Verify that the supplied
   long-term key pair matches before using its public key for SRV."
  [^KeyPair longterm & {:keys [expires-in-seconds] :or {expires-in-seconds 3600}}]
  (when-not (pos-int? expires-in-seconds)
    (throw (ex-info "P-384 lifetime must be a positive whole number of seconds" {})))
  (let [version compat/p384-version
        public (.getPublic longterm)
        raw (p384/encode-public-key public)
        online (p384/gen-key-pair)
        ;; P-384 has one version, with whole-second MINT and MAXT.
        start (* time/micros-per-second (time/micros->seconds (u/now-micros)))
        end (+ start (* time/micros-per-second expires-in-seconds))
        certificate (cert/make-certificate (.getPublic online) (.getPrivate longterm)
                                           {:version version :mint-micros start :maxt-micros end})]
    (when-not (cert/verify-cert? certificate public {:version version})
      (throw (ex-info "P-384 delegation did not verify against the long-term public key" {})))
    {:algorithm :ecdsa-p384
     :online-prv!! (.getPrivate online)
     :validity-micros [start end]
     :srv (srv/srv-value raw)
     version certificate}))

(defn- request-options [cert-map opts]
  ;; The identity stays fixed even when a delegation is missing.
  (assoc opts :algorithm (get cert-map :algorithm :ed25519) :srv (:srv cert-map)))

(defn- selected-request [packet opts]
  (when (bytes? packet)
    (when-let [req (try (rq/parse-request packet opts)
                        (catch clojure.lang.ExceptionInfo _ nil))]
      (when (srv/selected? (:srv opts) req)
        req))))

(defn- sign-group [version requests cert-map]
  (let [cert-bytes (get cert-map version)]
    (when-not (bytes? cert-bytes)
      (throw (ex-info "Missing delegation for version"
                      {:reason ::missing-delegation :version version})))
    (let [leaves (mapv (fn [{:keys [nonce request-bytes]}]
                         (compat/merkle-leaf-data version nonce request-bytes))
                       requests)
          {:keys [root paths]} (merkle/build-all leaves (compat/merkle-opts version))
          srep-bytes (srep/srep-bytes root {:version version
                                            :nonce (when (= 1 (count requests)) (:nonce (first requests)))
                                            :validity-micros (:validity-micros cert-map)})
          signature (sig/sign-srep srep-bytes (have some? (:online-prv!! cert-map))
                                   {:version version})]
      (mapv (fn [i {:keys [request-bytes nonce]} path]
              (rsp/response-bytes
               {:request-packet request-bytes
                :chosen-version version
                :nonce nonce
                :srep-bytes srep-bytes
                :signature signature
                :cert-bytes cert-bytes
                :index i
                :path path}))
            (range (count requests)) requests paths))))

(defn- version-replies [version requests cert-map on-error]
  (try
    (sign-group version requests cert-map)
    (catch clojure.lang.ExceptionInfo ex
      (when-not (#{::missing-delegation ::srep/outside-signing-window} (:reason (ex-data ex)))
        (throw ex))
      (when on-error (on-error version ex))
      nil)))

(defn respond
  "Respond to :request-bytes with :cert-map, including drafts 01 and 02.
   Return one slot in :replies and request counts :rejected and :response-failed.
   Options :min-size-bytes, :max-size-bytes and :on-error match batch-respond."
  [{:keys [request-bytes cert-map on-error] :as opts}]
  (if-let [req (selected-request request-bytes (request-options cert-map opts))]
    (if-let [replies (version-replies (:version req) [req] cert-map on-error)]
      {:replies replies :rejected 0 :response-failed 0}
      {:replies [nil] :rejected 0 :response-failed 1})
    {:replies [nil] :rejected 1 :response-failed 0}))

(defn batch-respond
  "Return :replies in input order, with nil slots for unanswered requests.
   :rejected counts invalid requests, SRV mismatches and drafts 01 and 02.
   :response-failed counts eligible requests in groups with a missing
   delegation or an out-of-window midpoint. Unexpected exceptions propagate.

   :min-size-bytes and :max-size-bytes bound the message as in parse-request.
   Optional :on-error receives [version exception] once per failed group."
  [packets cert-map & {:keys [on-error] :as opts}]
  (let [options (request-options cert-map opts)
        select-request
        (fn [pos packet]
          (when-let [req (selected-request packet options)]
            (when-not (= :signed-nonce (:layout (compat/profile (:version req))))
              (assoc req :pos pos))))
        respond-group
        (fn [result version requests]
          (if-let [replies (version-replies version requests cert-map on-error)]
            ;; The proof index is local to the group. Only the output slot
            ;; uses the position in the original batch.
            (assoc result :replies
                   (reduce-kv (fn [out i reply] (assoc out (:pos (requests i)) reply))
                              (:replies result) replies))
            (update result :response-failed + (count requests))))
        groups (group-by :version (keep-indexed select-request packets))
        eligible (reduce + 0 (map count (vals groups)))
        n (count packets)]
    (reduce-kv respond-group
               {:replies (vec (repeat n nil)) :rejected (- n eligible) :response-failed 0}
               groups)))
