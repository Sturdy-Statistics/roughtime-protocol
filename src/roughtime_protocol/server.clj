(ns roughtime-protocol.server
  (:require
   [roughtime-protocol.srep :as srep]
   [roughtime-protocol.compat :as compat]
   [roughtime-protocol.merkle :as merkle]

   [roughtime-protocol.config :as config]
   [roughtime-protocol.time :as time]
   [roughtime-protocol.util :as u]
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
        ;; Share a delegation only when timestamp format and signature context agree.
        google (issue 0x00)
        early  (issue 0x80000001)
        unix   (issue 0x80000008)
        modern (issue 0x8000000c)]
    (into {:online-prv!! (.getPrivate online-key)
           ;; Google and MJD preserve the latest start. Whole-second drafts
           ;; round down MAXT and therefore set the earliest deadline.
           :validity-micros [start (* time/micros-per-second (time/micros->seconds end))]
           :srv (-> lt-prv!! sign/private-key->public-key sign/public-key->raw-pub32 srv/srv-value)}
          (for [v config/supported-versions]
            [v (case (time/timestamp-format v)
                 :unix-micros google
                 :mjd early
                 :unix-seconds (if (< v 0x8000000c) unix modern))]))))

(defn respond
  "Respond to a single RoughTime request.

   Depending on the version, this is either a full Roughtime **packet**
   (with ROUGHTIM header), or a bare RoughTime **message**.

   ARGS

    :request-bytes - the full request (packet or message, depending on version).
    :min-size-bytes, :max-size-bytes - message bounds as in parse-request.
    :cert-map - a map containing:
      - `:online-prv!!` ↦ online private key
      - `:srv` ↦ 32-byte identifier of the long-term public key
      - {every supported version} ↦ DELE cert compatible with that version
      - optional `:validity-micros` ↦ [inclusive start, exclusive end] in
        Unix microseconds, enforced when sampling the signed midpoint

   Returns nil for an unmatched or malformed SRV, bytes on success.
   Other request validation errors throw."
  [{:keys [^bytes request-bytes cert-map] :as opts}]
  (let [{:keys [nonce version] :as parsed}
        (rq/parse-request request-bytes (select-keys opts [:min-size-bytes :max-size-bytes]))]
    (when (srv/selected? (:srv cert-map) parsed)
      (rsp/response-bytes
       {:request-packet request-bytes
        :chosen-version version
        :nonce nonce
        :validity-micros (:validity-micros cert-map)
        :online-prv (have some? (:online-prv!! cert-map))
        :cert-bytes (have bytes? (get cert-map version))}))))

;; Each distinct NONC would require its own signed SREP in these drafts.
(def ^:private single-request-versions #{0x80000001 0x80000002})

(defn- sign-batch [version parsed-request-batch cert-map]
  (let [leaves (mapv (fn [{:keys [nonce request-bytes]}]
                       (compat/merkle-leaf-data version nonce request-bytes))
                     parsed-request-batch)
        {:keys [root paths]} (merkle/build-all leaves (compat/merkle-opts version))
        srep-bytes (srep/srep-bytes root {:version version
                                          :validity-micros (:validity-micros cert-map)})
        cert-bytes (have bytes? (get cert-map version))
        signature (sig/sign-srep srep-bytes (have some? (:online-prv!! cert-map)))]
    (mapv (fn [i {:keys [request-bytes nonce]} path]
            (rsp/response-bytes
             {:request-packet (have bytes? request-bytes)
              :chosen-version version
              :nonce (have bytes? nonce)
              :srep-bytes srep-bytes
              :signature signature
              :cert-bytes cert-bytes
              :index i
              :path path}))
          (range (count parsed-request-batch)) parsed-request-batch paths)))

(defn batch-respond--single-version
  "Return a reply or nil per parsed request. Only matching requests
  participate in the Merkle tree, with consecutive proof indices."
  [version parsed-request-batch cert-map]
  (when-not (every? #(= version (:version %)) parsed-request-batch)
    (throw (ex-info "Batched requests must have consistent version."
                    {:expected-versions version
                     :versions (mapv :version parsed-request-batch)})))

  (let [n (count parsed-request-batch)
        selected? #(srv/selected? (:srv cert-map) %)]
    (cond
      (or (zero? n) (contains? single-request-versions version))
      (vec (repeat n nil))

      ;; Avoid building an index or copying a batch on the common path.
      (every? selected? parsed-request-batch)
      (sign-batch version parsed-request-batch cert-map)

      :else
      (let [slots (vec (keep-indexed (fn [i req] (when (selected? req) i)) parsed-request-batch))
            empty-replies (vec (repeat n nil))]
        (if (empty? slots)
          empty-replies
          (let [requests (mapv (vec parsed-request-batch) slots)
                replies (sign-batch version requests cert-map)]
            (reduce-kv (fn [out i pos] (assoc out pos (replies i))) empty-replies slots)))))))

(defn batch-respond
  "Respond to a batch of request packets, preserving input order.

   Invalid requests, SRV mismatches and drafts 01 or 02 have nil slots.
   Use respond for single requests that need those versions.
   :min-size-bytes and :max-size-bytes bound the message as in parse-request.
   Each group checks the optional :validity-micros in cert-map independently.

   An unexpected failure leaves the affected version's slots nil and calls
   the optional :on-batch-error function with the version and exception."
  [request-batch cert-map & {:keys [on-batch-error] :as opts}]
  (letfn [(parse [pos request-bytes]
            (when (bytes? request-bytes)
              (try
                (assoc (rq/parse-request request-bytes opts) :pos pos)
                (catch clojure.lang.ExceptionInfo _ nil))))

          (respond-group [replies version requests]
            ;; Leave the original slots empty. Never sign these individually.
            (if (contains? single-request-versions version)
              replies
              (try
                (let [responses (batch-respond--single-version version requests cert-map)]
                  (reduce-kv (fn [out i response]
                               (assoc out (:pos (nth requests i)) response))
                             replies responses))
                (catch Exception ex
                  (when on-batch-error (on-batch-error version ex))
                  replies))))]

    (let [groups (group-by :version (keep-indexed parse request-batch))]
      (reduce-kv respond-group (vec (repeat (count request-batch) nil)) groups))))
