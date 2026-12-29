(ns roughtime-protocol.client
  (:require
   [roughtime-protocol.util       :as util]
   [roughtime-protocol.time       :as time]
   [roughtime-protocol.tlv        :as tlv]
   [roughtime-protocol.compat     :as compat]
   [roughtime-protocol.merkle     :as merkle]
   [roughtime-protocol.p384       :as p384]
   [roughtime-protocol.packet     :as packet]
   [roughtime-protocol.request    :as request]
   [roughtime-protocol.response-fields :as fields]
   [roughtime-protocol.client-udp :as udp]
   [roughtime-protocol.sig        :as sig]
   [roughtime-protocol.sign       :as sign]))

(set! *warn-on-reflection* true)

(defn- key-decoder [key-type]
  (case key-type
    "ed25519" sign/raw-pub32->public-key
    "ecdsa-p384" p384/decode-public-key
    (throw (ex-info "Unsupported :public-key-type" {:field :public-key-type}))))

(defn parse-server-key
  "Decode a Base64 pin (Ed25519 by default). Return the wire bytes for SRV
   and the public key for delegation verification, or throw ExceptionInfo."
  ([s] (parse-server-key s "ed25519"))
  ([s key-type]
   (when-not (string? s)
     (throw (ex-info "Expected a Base64 string for :public-key" {:field :public-key})))
   (try
     (let [raw (util/b64->bytes s)]
       {:raw raw :key ((key-decoder key-type) raw)})
     (catch IllegalArgumentException ex
       (let [expected (if (= key-type "ecdsa-p384") "P-384 key (52 bytes)" "Ed25519 key (32 bytes)")]
         (throw (ex-info (str "Invalid :public-key. Expected a Base64-encoded " expected ".")
                         {:field :public-key} ex)))))))

(defn parse-request-key
  "Check that the requested version is enabled, then validate and decode its key."
  [{:keys [public-key public-key-type version-no] :or {public-key-type "ed25519"}}]
  (when-not (compat/client-version? version-no)
    (throw (ex-info "Unsupported :version-no"
                    {:field :version-no :version-no version-no})))
  (let [expected (name (get-in (compat/profile version-no) [:scheme :algorithm]))]
    (when-not (= public-key-type expected)
      (throw (ex-info (str "Version " (util/long->hex version-no) " requires an " expected " public key")
                      {:field :public-key-type :version-no version-no})))
    (parse-server-key public-key public-key-type)))

(defn build-request-packet
  "Build a request for the server's :version-no and base64 :public-key.
   Omit :msg-size to use the request builder's default message length.
   Pass nil for nonce to generate one of the required length."
  ^bytes [{:keys [version-no msg-size] :as server} ^bytes nonce]
  (request/make-request
   (cond-> {:public-key (:raw (parse-request-key server))
            :ver [version-no]
            :nonce nonce}
     (some? msg-size) (assoc :msg-size msg-size))))

(defn response->exchange
  [{:keys [^bytes request-bytes
           response-bytes
           server-map]}]
  (let [resp (-> (:bytes response-bytes)
                 (packet/decode-packet {:min-size-bytes 0})
                 :message
                 tlv/decode-rt-message-recursive)
        req (packet/decode-packet request-bytes {:min-size-bytes 0})]
    (request/validate-framing! req)
    {:parsed        resp
     :resp-bytes    response-bytes
     :request       (tlv/decode-rt-message-recursive (:message req) :request)
     :request-bytes request-bytes
     :server-map    server-map
     :now           (util/now-seconds)}))

(defn- get-signed-data
  "Check the response header and extract the original bytes for signature verification."
  [exchange version]
  (let [{:keys [packet-len message]}
        (packet/decode-packet (get-in exchange [:resp-bytes :bytes]) {:min-size-bytes 0})]
    (when (and packet-len (zero? version))
      (throw (ex-info "Unexpected ROUGHTIM header in Google response" {})))
    (when (and (nil? packet-len) (pos? version))
      (throw (ex-info "Missing ROUGHTIM header in IETF response" {})))
    {:srep-bytes (get message "SREP")
     :dele-bytes (get (tlv/decode-rt-message (get message "CERT")) "DELE")}))

(defn- get-public-keys
  [{:keys [parsed server-map]}]
  (let [path ["CERT" "DELE" "PUBK"]
        key-type (get server-map :public-key-type "ed25519")]
    {:lt-pub (:key (parse-server-key (:public-key server-map) key-type))
     :online-pub
     (try
       ((key-decoder key-type) (get-in parsed path))
       (catch IllegalArgumentException ex
         (throw (ex-info (str "CERT.DELE.PUBK is an invalid " key-type " public key")
                         {:field "PUBK" :path path} ex))))}))

(defn- get-timestamps
  "Return all three signed timestamps in Unix microseconds."
  [exchange version]
  (let [dele (get-in exchange [:parsed "CERT" "DELE"])]
    {:mint (time/timestamp->micros version (get dele "MINT"))
     :midp (time/timestamp->micros version (get-in exchange [:parsed "SREP" "MIDP"]))
     :maxt (time/timestamp->micros version (get dele "MAXT"))}))

(defn- validate-root
  [exchange & {:keys [chosen-version overrides]}]

  (let [ ;; INDX and PATH always top-level
        index         (get-in exchange [:parsed "INDX"])
        path          (get-in exchange [:parsed "PATH"])
        ;; ROOT always inside SREP
        root-returned (get-in exchange [:parsed "SREP" "ROOT"])

        ;; Merkle leaf data depends on version
        leaf-data     (compat/merkle-leaf-data chosen-version
                                               (get-in exchange [:request "NONC"])
                                               (:request-bytes exchange))

        opts          (merge (compat/merkle-opts chosen-version)
                             overrides)

        root-ok?      (merkle/valid-proof? {:leaf-data leaf-data
                                            :index index
                                            :path-bytes path
                                            :root root-returned}
                                           opts)]

    (when-not (:ok root-ok?)
      (throw (ex-info "Failed ROOT check"
                      {:returned (util/bytes->hex-string root-returned)
                       ;; returns the reconstruct-root on error
                       :reconstructed (util/bytes->hex-string (:root-reconst root-ok?))}))))
  :ok)

(defn validate-response
  "Check the version-specific fields, signed bytes, proof and validity period.
   Experimental P-384 requires an explicit :version-no and :public-key-type
   in the server map and a request offering only that version.
   Return :ok on success or throw ExceptionInfo on validation failure."
  [exchange & {:keys [overrides]}]
  (let [ver (fields/validate! exchange)
        ;; signed data (bytes)
        {:keys [srep-bytes dele-bytes]} (get-signed-data exchange ver)
        ;; signatures
        dele-sig     (get-in exchange [:parsed "CERT" "SIG"])
        srep-sig     (get-in exchange [:parsed "SIG"])
        ;; signing keys
        {:keys [online-pub lt-pub]} (get-public-keys exchange)
        ;; timestamps
        {:keys [mint midp maxt]} (get-timestamps exchange ver)

        ;; tests
        srep-ok      (sig/verify-srep? srep-bytes online-pub srep-sig {:version ver})
        dele-ok      (sig/verify-dele? dele-bytes lt-pub     dele-sig {:version ver})
        ;; NB validate-root throws on validation failure
        _root-ok     (validate-root exchange {:chosen-version ver
                                              :overrides overrides})
        time-ok      (<= mint midp maxt)
        ;;
        hx util/bytes->hex-string]

    (when-not dele-ok (throw (ex-info "Invalid delegation signature"
                                      {:dele-bytes    (hx dele-bytes)
                                       :dele          (-> exchange
                                                          (get-in [:parsed "CERT" "DELE"])
                                                          (tlv/print-rt-message-recursive))
                                       :lt-public-key (get-in exchange [:server-map :public-key])
                                       :dele-sig      (hx dele-sig)})))
    (when-not time-ok (throw (ex-info "Expired delegation signature"
                                      {:mint (get-in exchange [:parsed "CERT" "DELE" "MINT"])
                                       :maxt (get-in exchange [:parsed "CERT" "DELE" "MAXT"])
                                       :midp (get-in exchange [:parsed "SREP" "MIDP"])
                                       :expired-at (time/format-duration
                                                    (quot (- midp maxt) time/micros-per-second))})))
    (when-not srep-ok (throw (ex-info "Invalid exchange signature"
                                      {:srep-bytes        (hx srep-bytes)
                                       :online-public-key (hx (get-in exchange [:parsed "CERT" "DELE" "PUBK"]))
                                       :srep-sig          (hx srep-sig)})))

    :ok))

(defn make-request
  "Send and verify a UDP exchange. Retries reuse the same packet and nonce.
  The server map's :msg-size defaults to 1024 bytes before framing. Options
  include :nonce, :retries (2), :timeout-ms (1000 per receive), and an optional
  :max-elapsed-ns budget for the entire query. Return :elapsed-ns through final
  decoding so the caller can identify a late but valid reply."
  [server-map & {:keys [nonce retries timeout-ms max-elapsed-ns]
                 :or {retries 2 timeout-ms 1000}}]
  (let [start (udp/now-ns)
        request (build-request-packet server-map nonce)
        verify (fn [response]
                 (let [exchange (response->exchange {:request-bytes request
                                                     :response-bytes response
                                                     :server-map server-map})
                       elapsed (unchecked-subtract (udp/now-ns) start)]
                   (when (= :ok (validate-response exchange))
                     (assoc exchange :elapsed-ns elapsed))))]
    (udp/send-udp server-map request
                  {:timeout-ms timeout-ms :retries retries :verify-src? true
                   :deadline-ns (when max-elapsed-ns (unchecked-add start (long max-elapsed-ns)))
                   :verify-response verify})))

(defn process-time
  "Report the reply's wire version, whole Unix seconds and the precise
   midpoint and radius in microseconds. Call validate-response first."
  [exchange]
  (let [version (fields/version (:parsed exchange))
        {:keys [maxt midp]} (get-timestamps exchange version)
        midp-seconds (time/micros->seconds midp)
        local-time (:now exchange)]
    {:response-version version
     :skew (long (- local-time midp-seconds))
     :online-key-expires-in (time/format-duration (quot (- maxt midp) time/micros-per-second))
     :maxt (time/micros->seconds maxt)
     :midp midp-seconds
     :midp-micros midp
     :radi-micros (time/radius->micros version (get-in exchange [:parsed "SREP" "RADI"]))
     :local-time local-time}))
