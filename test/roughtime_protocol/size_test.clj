(ns roughtime-protocol.size-test
  (:require [clojure.test :refer [deftest is testing]]
            [roughtime-protocol.client :as client]
            [roughtime-protocol.config :as config]
            [roughtime-protocol.packet :as packet]
            [roughtime-protocol.request :as request]
            [roughtime-protocol.server :as server]
            [roughtime-protocol.sign :as sign]
            [roughtime-protocol.util :as u]))

(set! *warn-on-reflection* true)

(defn- outcome [f]
  (try (f)
       (catch clojure.lang.ExceptionInfo ex (ex-message ex))))

(defn- check-sizes [version opts cases]
  (let [lt (sign/gen-ed25519-kp)
        certs (server/mint-new-certificate-map (.getPrivate lt))
        requests (mapv #(request/make-request {:ver [version] :msg-size (first %)}) cases)
        {:keys [replies rejected response-failed]} (server/batch-respond requests certs opts)]
    (is (= (count cases) (count replies)))
    (is (= (count (filter second cases)) rejected))
    (is (zero? response-failed))
    (doseq [[i [size error]] (map-indexed vector cases)]
      (testing (str "version " version ", message bytes " size ", limits " opts)
        (let [req (requests i)
              parsed (outcome #(request/parse-request req opts))
              single (server/respond (assoc opts :request-bytes req :cert-map certs))]
          (is (= (+ size (if (zero? version) 0 12)) (alength ^bytes req)))
          (if error
            (do
              (is (and (string? parsed) (re-find error parsed)) (str parsed))
              (is (= {:replies [nil] :rejected 1 :response-failed 0} single))
              (is (nil? (replies i))))
            (do
              (is (= size (:message-len parsed)) (str parsed))
              (is (bytes? (first (:replies single))))
              (is (bytes? (replies i))))))))))

(deftest client-request-sizes
  (let [key (u/bytes->b64 (byte-array 32))
        sizes (fn [server]
                (let [req (client/build-request-packet (assoc server :public-key key) nil)]
                  [(:message-len (request/parse-request req)) (alength req)]))]
    (testing "an omitted size defaults to 1024 message bytes before framing"
      (is (= [1024 1024] (sizes {:version-no 0})))
      (is (= [1024 1036] (sizes {:version-no config/fiducial-version}))))
    (testing "an explicit size controls the message length"
      (is (= [1280 1280] (sizes {:version-no 0 :msg-size 1280})))
      (is (= [1012 1024] (sizes {:version-no config/fiducial-version :msg-size 1012}))))))

(deftest default-request-limits
  (check-sizes 0 {} [[1012 #"smaller"] [1020 #"smaller"] [1024 nil]
                     [2048 nil] [2052 #"larger"]])
  (check-sizes config/fiducial-version {}
               [[1008 #"smaller"] [1012 nil] [1024 nil] [2048 nil] [2052 #"larger"]])
  (testing "the client still pads the message to 1024 bytes by default"
    (is (= 1024 (alength (request/make-request {:ver [0]}))))
    (is (= 1036 (alength (request/make-request {}))))))

(deftest message-limits-exclude-framing
  (doseq [v [0 config/fiducial-version]]
    (check-sizes v {:min-size-bytes 1040 :max-size-bytes 1040}
                 [[1036 #"smaller"] [1040 nil] [1044 #"larger"]])
    (check-sizes v {:max-size-bytes 4080} [[4080 nil] [4084 #"larger"]]))
  (testing "the packet floor still applies when a caller lowers the message minimum"
    (check-sizes 0 {:min-size-bytes 1012} [[1012 #"smaller"] [1024 nil]]))
  (testing "the low-level decoder can still read short responses"
    (let [certs (server/mint-new-certificate-map (.getPrivate (sign/gen-ed25519-kp)))
          {[reply] :replies} (server/respond {:request-bytes (request/make-request {})
                                             :cert-map certs})]
      (is (< (:packet-len (packet/decode-packet reply {:min-size-bytes 0})) 1024)))))
