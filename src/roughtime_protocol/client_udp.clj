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

(defn- check-udp-options! [timeout-ms retries]
  (when-not (and (nat-int? retries) (pos-int? timeout-ms) (<= timeout-ms Integer/MAX_VALUE))
    (throw (ex-info "Invalid UDP timeout or retry count" {:timeout-ms timeout-ms :retries retries}))))

(defn- open-socket ^DatagramSocket []
  (DatagramSocket.))

(defn- receive-reply [^DatagramSocket sock ^DatagramPacket packet timeout-ms]
  (.setSoTimeout sock (int timeout-ms))
  (try
    (.receive sock packet)
    {:bytes (Arrays/copyOf (.getData packet) (.getLength packet))
     :from (.getSocketAddress packet)}
    (catch SocketTimeoutException _ nil)))

(defn send-udp-once
  "Use a positive receive timeout in milliseconds.
  With three arguments, return a raw reply or nil on timeout.
  With an absolute deadline (or nil), return nil only if the send was skipped.
  Otherwise return the send time with the receive timeout and reply, or an I/O error."
  ([addr req ^long timeout-ms]
   (let [{:keys [reply error]} (send-udp-once addr req timeout-ms nil)]
     (if error (throw error) reply)))
  ([^InetSocketAddress addr ^bytes req timeout-ms deadline-ns]
   (check-udp-options! timeout-ms 0)
   (let [size (max 2048 (* 2 (alength req)))
         recv (DatagramPacket. (byte-array size) size)
         packet (DatagramPacket. req (alength req) addr)]
     (with-open [sock (open-socket)]
       (try (.setReceiveBufferSize sock size)
            (catch IOException _))
       ;; Exclude setup from the interval between transmissions.
       (let [sent-ns (now-ns)]
         (when (pos? (remaining-ns deadline-ns sent-ns))
           (try
             (.send sock packet)
             (let [ms (receive-ms deadline-ns (now-ns) timeout-ms)]
               {:sent-ns sent-ns :timeout-ms ms
                :reply (when ms (receive-reply sock recv ms))})
             (catch IOException ex {:sent-ns sent-ns :error ex}))))))))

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

(defn- request-once [addr req timeout-ms deadline-ns]
  ;; Avoid opening a socket if the budget expired after await-turn.
  (let [start (now-ns)]
    (when-let [ms (receive-ms deadline-ns start timeout-ms)]
      (try
        (send-udp-once addr req ms deadline-ns)
        ;; Socket creation can fail before a send timestamp exists.
        (catch IOException ex {:sent-ns start :error ex})))))

(defn- verify-reply [^InetSocketAddress addr {:keys [from] :as reply} verify-src? verify-response]
  ;; The source port can differ from the destination port.
  (when (and reply (or (not verify-src?)
                       (and from (= (.getAddress addr) (.getAddress ^InetSocketAddress from)))))
    (try
      (if verify-response
        (if-let [verified (verify-response reply)]
          [verified nil]
          [nil (ex-info "Response verification failed" {})])
        [reply nil])
      (catch ExceptionInfo ex [nil ex])
      (catch IOException ex [nil ex]))))

(defn send-udp
  "Send one packet over UDP, with up to :retries additional attempts (default
  2), :timeout-ms per receive (default 1000) and source IP checking by default.
  :deadline-ns is an optional monotonic deadline for sends and receive waits.
  :verify-response must return the verified result or throw ExceptionInfo.
  Without a verifier, return the raw reply and retain any failure history."
  [server-map ^bytes req-bytes
   {:keys [timeout-ms retries verify-src? verify-response deadline-ns]
    :or {timeout-ms 1000 retries 2 verify-src? true}}]
  (check-udp-options! timeout-ms retries)
  (let [addr (resolve-server server-map)
        ;; A server can have multiple addresses, ports and wire versions.
        peer (if-let [pin (:public-key server-map)] (u/bytes->b64 (u/b64->bytes pin)) addr)]
    (with-peer peer deadline-ns
      (fn [state]
        (loop [attempt 1 last-error nil]
          (await-turn @state deadline-ns last-error)
          (let [{:keys [sent-ns reply error] timeout :timeout-ms}
                (or (request-once addr req-bytes timeout-ms deadline-ns)
                    (no-time! last-error 0))
                [result invalid] (verify-reply addr reply verify-src? verify-response)]
            (if result
              (do
                ;; A raw packet is not evidence of a successful exchange.
                (cond
                  verify-response (vreset! state nil)
                  @state (vswap! state assoc :sent-ns sent-ns))
                result)
              (let [failure (or error invalid
                                (ex-info "No UDP response received"
                                         {:server server-map :attempts attempt :timeout-ms timeout}))]
                (vreset! state {:sent-ns sent-ns :failures (inc (get @state :failures 0))})
                (if (<= attempt retries)
                  (recur (inc attempt) failure)
                  (throw failure))))))))))
