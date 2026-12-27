(ns roughtime-protocol.rfc10049-test
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [roughtime-protocol.client :as client]
            [roughtime-protocol.merkle :as merkle]
            [roughtime-protocol.packet :as packet]
            [roughtime-protocol.sign :as sign]
            [roughtime-protocol.srv :as srv]
            [roughtime-protocol.tlv :as tlv]
            [roughtime-protocol.util :as u]))

(set! *warn-on-reflection* true)

(defn- exchange [{:keys [public-key request response rand]}]
  (assoc (client/response->exchange
          {:server-map {:public-key public-key :version-no 1}
           :request-bytes (u/b64->bytes request)
           :response-bytes {:bytes (u/b64->bytes response)}})
         :rand (some-> rand u/b64->bytes)))

(defn- report [name]
  (let [resource (io/resource (str "rfc10049/" name ".edn"))]
    (mapv exchange (:responses (edn/read-string (slurp resource))))))

(defn- check-signatures [wire long-term online rfc?]
  ;; Check each signature independently over the original tag value. A failed
  ;; delegation must not hide the response signature's context in Appendix B.
  (let [cert (tlv/decode-rt-message (wire "CERT"))]
    (doseq [[prefix expected] [["Roughtime" rfc?] ["RoughTime" (not rfc?)]]]
      (testing prefix
        (let [dele (.getBytes (str prefix " v1 delegation signature\0") "US-ASCII")
              srep (.getBytes (str prefix " v1 response signature\0") "US-ASCII")]
          (is (= expected (sign/verify-with-context dele (cert "DELE") long-term (cert "SIG"))))
          (is (= expected (sign/verify-with-context srep (wire "SREP") online (wire "SIG")))))))))

(defn- check-exchange [{:keys [request request-bytes parsed resp-bytes server-map]} rfc?]
  (let [{:keys [raw key]} (client/parse-server-key (:public-key server-map))
        {:keys [message packet-len]} (packet/decode-packet (:bytes resp-bytes) :min-size-bytes 0)
        srep (parsed "SREP")
        dele (get-in parsed ["CERT" "DELE"])]
    (is (= 1036 (alength ^bytes request-bytes)))
    (is (= 416 packet-len))
    (is (= [1] (request "VER") (srep "VERS")))
    (is (= 1 (srep "VER")))
    (is (= 0 (request "TYPE")))
    (is (= 1 (parsed "TYPE")))
    (is (u/bytes= (request "ZZZZ") (byte-array 912)))
    (is (u/bytes= (request "SRV") (srv/srv-value raw)))
    (is (= 32 (alength ^bytes (request "NONC"))))
    (is (u/bytes= (request "NONC") (parsed "NONC")))
    (is (<= (dele "MINT") (srep "MIDP") (dele "MAXT")))
    (is (= 3 (srep "RADI")))
    (is (zero? (parsed "INDX")))
    (is (zero? (alength ^bytes (parsed "PATH"))))
    (is (u/bytes= (srep "ROOT") (merkle/hash-leaf 32 request-bytes)))
    (check-signatures message key (sign/raw-pub32->public-key (dele "PUBK")) rfc?)))

(deftest appendix-b-exchanges
  (doseq [[source rfc?] [["erratum-9238" true] ["appendix-b" false]]
          :let [exchanges (report source)]]
    (testing source
      (is (= 3 (count exchanges)))
      (doseq [[i x] (map-indexed vector exchanges)]
        (testing (str "exchange " (inc i))
          (check-exchange x rfc?)))
      (doseq [[previous current] (partition 2 1 exchanges)]
        (let [packet (get-in previous [:resp-bytes :bytes])
              fresh (:rand current)]
          (is (= 32 (alength ^bytes fresh)))
          (is (u/bytes= (get-in current [:request "NONC"])
                        (u/sha512-bytes 32 (u/concat-bytes [packet fresh])))))))))

;; RFC 10049 §8.2. A positive gap contradicts the order established by the nonces.
(defn- gap-seconds [earlier later]
  (- (- (earlier "MIDP") (earlier "RADI"))
     (+ (later "MIDP") (later "RADI"))))

(deftest corrected-measurement-sequence
  (let [[a b c] (mapv #(get-in % [:parsed "SREP"]) (report "erratum-9238"))]
    (is (= [1773685571 1773685571 1773599171] (mapv #(get % "MIDP") [a b c])))
    (is (= -6 (gap-seconds a b)))
    (is (= 86394 (gap-seconds a c)))
    (is (= 86394 (gap-seconds b c)))))
