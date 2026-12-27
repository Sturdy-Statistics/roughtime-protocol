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
   [roughtime-protocol.response :as rsp]

   [taoensso.truss :refer [have]])
  (:import
   (java.security KeyPair PrivateKey)))

(set! *warn-on-reflection* true)

(defn mint-new-certificate-map
  "Makes a new online keypair and mints DELE certificates compatible with
  different versions of the protocol.  Returns a map with keys
    `:online-prv!!` ↦ online private key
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
    (into {:online-prv!! (.getPrivate online-key)}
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
    :cert-map - a map containing:
      - `:online-prv!!` ↦ online private key
      - {every supported version} ↦ DELE cert compatible with that version
      - optional `:validity-micros` ↦ [inclusive start, exclusive end] in
        Unix microseconds, enforced when sampling the signed midpoint

   Returns bytes on success; otherwise throws."
  [{:keys [^bytes request-bytes
           cert-map
           ^long min-size-bytes]
    :or {min-size-bytes config/min-msg-size}}]
  (let [{:keys [nonce version]}
        (rq/parse-request request-bytes {:min-size-bytes min-size-bytes})]
    (rsp/response-bytes
     {:request-packet request-bytes
      :chosen-version version
      :nonce nonce
      :validity-micros (:validity-micros cert-map)
      :online-prv (have some? (:online-prv!! cert-map))
      :cert-bytes (have bytes? (get cert-map version))})))

;; Each distinct NONC would require its own signed SREP in these drafts.
(def ^:private single-request-versions #{0x80000001 0x80000002})

(defn batch-respond--single-version
  "Sign one group of parsed requests. Drafts 01 and 02 get a nil per input."
  [version parsed-request-batch cert-map]
  (when-not (every? #(= version (:version %)) parsed-request-batch)
    (throw (ex-info "Batched requests must have consistent version."
                    {:expected-versions version
                     :versions (mapv :version parsed-request-batch)})))

  (if (contains? single-request-versions version)
    (vec (repeat (count parsed-request-batch) nil))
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
            (range (count parsed-request-batch)) parsed-request-batch paths))))

(defn batch-respond
  "Respond to a batch of request packets, preserving input order.

   Invalid requests and requests negotiated as drafts 01 or 02 have nil
   slots. Use respond for single requests that need those versions.
  Each group checks the optional :validity-micros in cert-map independently.

   An unexpected failure leaves the affected version's slots nil and calls
   the optional :on-batch-error function with the version and exception."
  [request-batch cert-map & {:keys [min-size-bytes on-batch-error]
                             :or {min-size-bytes config/min-msg-size}}]
  (letfn [(parse [pos request-bytes]
            (when (bytes? request-bytes)
              (try
                (assoc (rq/parse-request request-bytes {:min-size-bytes min-size-bytes})
                       :pos pos)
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
