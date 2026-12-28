(ns roughtime-protocol.client-udp
  (:require [roughtime-protocol.util :as u])
  (:import
   (clojure.lang ExceptionInfo)
   (java.io IOException)
   (java.net DatagramSocket DatagramPacket
             InetSocketAddress
             InetAddress Inet4Address
             SocketTimeoutException URI URISyntaxException)
   (java.util Arrays)
   (java.util.concurrent TimeUnit)))

(set! *warn-on-reflection* true)

(def ^:dynamic *retry-context*
  "One retry history per client process. Bind a fresh history with a monotonic
  clock and sleeper for deterministic tests."
  {:peers (atom {})
   :now-ns #(System/nanoTime)
   :sleep-ns #(.sleep TimeUnit/NANOSECONDS (long %))})

(defn now-ns ^long []
  ((:now-ns *retry-context*)))

(defn parse-address
  "Parse host:port or [IPv6]:port without a DNS lookup. Return the unbracketed
  :host and numeric :port or throw ExceptionInfo for an invalid endpoint."
  [address]
  (let [^URI uri (when (string? address)
                   (try (URI. (str "udp://" address))
                        (catch URISyntaxException _ nil)))
        ^String host (some-> uri .getHost)
        port (some-> uri .getPort)]
    ;; The entire input must be the authority, without credentials or a path.
    (when-not (and host (= address (.getRawAuthority uri))
                   (nil? (.getRawUserInfo uri)) (<= 1 port 65535))
      (throw (ex-info "Invalid UDP address. Expected host:port or [IPv6]:port with port 1–65535."
                      {:address address})))
    {:host (if (.startsWith host "[") (subs host 1 (dec (count host))) host)
     :port port}))

(defn- resolve-host
  "Resolve host:port to a concrete InetSocketAddress (prefers IPv4 if available)."
  ^InetSocketAddress [^String host ^long port]
  (let [addrs (InetAddress/getAllByName host)
        ipv4  (some #(when (instance? Inet4Address %) %) addrs)
        pick  (or ipv4 (first addrs))]
    (InetSocketAddress. ^InetAddress pick port)))

(defn- resolve-server [{:keys [addresses]}]
  (if-let [endpoint (first (filter #(= "udp" (:protocol %)) addresses))]
    (let [{:keys [host port]} (parse-address (:address endpoint))]
      (resolve-host host port))
    (throw (ex-info "No UDP address configured for server" {:addresses addresses}))))

(defn- ceil-ms [ns]
  ;; DatagramSocket treats a zero timeout as infinite.
  (inc (quot (dec ns) 1000000)))

(defn- remaining-ns [deadline now]
  (if deadline (unchecked-subtract (long deadline) (long now)) Long/MAX_VALUE))

(defn- receive-ms [deadline now timeout-ms]
  (let [left (remaining-ns deadline now)]
    (when (pos? left) (min timeout-ms (ceil-ms left)))))

(defn- attempt-timing
  "Return nil when it is too late to send. Sample again after socket setup."
  [deadline timeout-ms]
  (let [now (now-ns)]
    (when-let [ms (receive-ms deadline now timeout-ms)]
      {:sent-ns now :timeout-ms ms :deadline-ns deadline})))

(defn- open-socket ^DatagramSocket []
  (DatagramSocket.))

(defn send-udp-once
  "Send req bytes to addr and attempt to receive one reply within timeout-ms.
   Returns {:bytes <byte[]> :from <InetSocketAddress>} or nil on timeout."
  [^InetSocketAddress addr ^bytes req ^long timeout-ms]
  (let [timing (or (:timing *retry-context*) (volatile! nil))
        deadline (:deadline-ns @timing)
        size (max 2048 (* 2 (alength req)))
        buf (byte-array size)
        recv (DatagramPacket. buf size)
        send-pkt (DatagramPacket. req (alength req) addr)]
    (with-open [sock (open-socket)]
      (try (.setReceiveBufferSize sock size)
           (catch IOException _))
      ;; Socket setup can take time. Measure backoff from the actual send.
      (vreset! timing (attempt-timing deadline timeout-ms))
      (when @timing
        (.send sock send-pkt)
        (let [ms (receive-ms deadline (now-ns) timeout-ms)]
          (vswap! timing assoc :timeout-ms ms)
          (when ms
            (.setSoTimeout sock (int ms))
            (try
              (.receive sock recv)
              {:bytes (Arrays/copyOf buf (.getLength recv))
               :from (.getSocketAddress recv)}
              (catch SocketTimeoutException _ nil))))))))

;; RFC 10049 §5 specifies minimum intervals between transmissions. Time
;; already spent receiving and verifying a reply counts toward the interval.
(defn- interval-ns [failures]
  (let [seconds (min 86400.0 (Math/pow 1.5 (dec failures)))]
    (long (Math/ceil (* 1.0e9 seconds)))))

(defn- no-time! [last-error wait]
  (throw (or last-error
             (ex-info "No time for another UDP request within the exchange limit"
                      {:attempts 0 :retry-after-ns wait}))))

(defn- await-turn
  "Wait only for the unelapsed part of the interval. Never wait past the
  exchange budget or start another attempt at the deadline."
  [{:keys [sent-ns failures]} deadline last-error]
  (loop []
    (let [now (now-ns)
          remaining (remaining-ns deadline now)
          wait (if sent-ns
                 (max 0 (- (interval-ns failures) (unchecked-subtract now (long sent-ns))))
                 0)]
      (when (>= wait remaining) (no-time! last-error wait))
      (when (pos? wait)
        ((:sleep-ns *retry-context*) wait)
        (recur)))))

(defn- with-peer
  "Serialize a peer's queries without holding a global lock during I/O.
  Only unsuccessful peers need an entry between queries."
  [peer deadline query]
  (let [peers (:peers *retry-context*)
        done (promise)]
    (loop []
      (let [[before _] (swap-vals! peers update peer
                                   #(if (:active %) % (assoc % :active done)))
            previous (get before peer)]
        (if-let [active (:active previous)]
          (let [left (remaining-ns deadline (now-ns))]
            (when-not (and (pos? left) (deref active (ceil-ms left) nil))
              (throw (ex-info "UDP exchange limit reached waiting for this server" {:attempts 0})))
            (recur))
          (let [state (volatile! previous)]
            (try
              (query state)
              (finally
                (if @state (swap! peers assoc peer @state) (swap! peers dissoc peer))
                (deliver done true)))))))))

(defn- request-once
  "Only transport and packet validation errors are retryable. Preserve the
  original error when the query runs out of attempts or time."
  [^InetSocketAddress addr req timing verify-src? verify-response]
  (try
    ;; Share this attempt's timing only during I/O, including on timeout or error.
    (let [{:keys [from] :as reply}
          (binding [*retry-context* (assoc *retry-context* :timing timing)]
            (send-udp-once addr req (:timeout-ms @timing)))]
      ;; The source port can differ from the destination port.
      (when (and reply (or (not verify-src?)
                           (and from (= (.getAddress addr) (.getAddress ^InetSocketAddress from)))))
        (if verify-response
          (if-let [verified (verify-response reply)]
            [verified nil]
            [nil (ex-info "Response verification failed" {})])
          [reply nil])))
    (catch ExceptionInfo ex [nil ex])
    (catch IOException ex [nil ex])))

(defn send-udp
  "Send one packet over UDP, with up to :retries additional attempts (default
  2), :timeout-ms per receive (default 1000) and source IP checking by default.
  :deadline-ns is an optional monotonic deadline for sends and receive waits.
  :verify-response must return the verified result or throw ExceptionInfo.
  Without a verifier, return the raw reply and retain any failure history."
  [server-map ^bytes req-bytes
   {:keys [timeout-ms retries verify-src? verify-response deadline-ns]
    :or {timeout-ms 1000 retries 2 verify-src? true}}]
  (when-not (and (nat-int? retries) (pos-int? timeout-ms) (<= timeout-ms Integer/MAX_VALUE))
    (throw (ex-info "Invalid UDP timeout or retry count" {:timeout-ms timeout-ms :retries retries})))
  (let [addr (resolve-server server-map)
        ;; A server can have multiple addresses, ports and wire versions.
        peer (if-let [pin (:public-key server-map)] (u/bytes->b64 (u/b64->bytes pin)) addr)]
    (with-peer peer deadline-ns
      (fn [state]
        (loop [attempt 1 last-error nil]
          (await-turn @state deadline-ns last-error)
          (let [timing (volatile! (attempt-timing deadline-ns timeout-ms))
                [result error] (when @timing
                                 (request-once addr req-bytes timing verify-src? verify-response))
                {sent-ns :sent-ns timeout :timeout-ms} @timing]
            (when-not sent-ns (no-time! last-error 0))
            (if result
              (do
                ;; A raw packet is not evidence of a successful exchange.
                (cond
                  verify-response (vreset! state nil)
                  @state (vswap! state assoc :sent-ns sent-ns))
                result)
              (let [failure (or error (ex-info "No UDP response received"
                                               {:server server-map :attempts attempt
                                                :timeout-ms timeout}))]
                (vreset! state {:sent-ns sent-ns :failures (inc (get @state :failures 0))})
                (if (<= attempt retries)
                  (recur (inc attempt) failure)
                  (throw failure))))))))))
