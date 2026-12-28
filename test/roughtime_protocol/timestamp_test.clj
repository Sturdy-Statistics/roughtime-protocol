(ns roughtime-protocol.timestamp-test
  (:require [clojure.test :refer [deftest is testing]]
            [roughtime-protocol.cert :as cert]
            [roughtime-protocol.client :as client]
            [roughtime-protocol.config :as config]
            [roughtime-protocol.endian :as e]
            [roughtime-protocol.request :as request]
            [roughtime-protocol.server :as server]
            [roughtime-protocol.sig :as sig]
            [roughtime-protocol.sign :as sign]
            [roughtime-protocol.srep :as srep]
            [roughtime-protocol.time :as time]
            [roughtime-protocol.tlv :as tlv]
            [roughtime-protocol.util :as u]))

(def ^:private early [0x80000001 0x80000002 0x80000003 0x80000004 0x80000006])

(defn- at-micros [us f]
  (with-redefs [u/now-micros (fn ^long [] us)
                u/now-seconds (fn ^long [] (Math/floorDiv (long us) 1000000))]
    (f)))

(defn- midpoint-hex [version opts]
  (-> (srep/srep-bytes (byte-array (if (zero? version) 64 32))
                       (merge {:version version :nonce (byte-array 64)} opts))
      tlv/decode-rt-message (get "MIDP") u/bytes->hex-string))

(deftest midpoint-wire-format
  ;; 1970-01-01 is MJD 40587. The low 40 bits reset at UTC midnight.
  (doseq [version early]
    (testing (u/long->hex version)
      (doseq [[us expected] [[0 "00000000008b9e00"]
                             [86399999999 "ff5fd71d148b9e00"]
                             [86400000000 "00000000008c9e00"]]]
        (is (= expected (at-micros us #(midpoint-hex version {})))))
      (is (= "00000000008c9e00" (midpoint-hex version {:midp 86400})))))
  (testing "Google retains Unix microseconds and draft 08 uses Unix seconds"
    (at-micros 1000001
      #(do (is (= "41420f0000000000" (midpoint-hex 0 {})))
           (is (= "0100000000000000" (midpoint-hex 0x80000008 {})))))))

(defn- wire-time [hex]
  (e/uint64-le->bigint (u/hex-string->bytes hex)))

(deftest mjd-range
  (testing "Before the Unix epoch and across the uint64 sign bit"
    (doseq [[us hex] [[-1 "ff5fd71d148a9e00"]
                      [721269014400000000 "0000000000000080"]]]
      (is (= hex (at-micros us #(midpoint-hex 0x80000006 {}))))
      (is (= us (time/timestamp->micros 0x80000006 (wire-time hex))))))
  (testing "The JVM clock cannot represent an explicit leap second"
    (is (thrown? clojure.lang.ExceptionInfo
                 (time/timestamp->micros 0x80000006 (wire-time "0060d71d1499e100"))))))

(deftest decode-across-midnight
  (let [exchange {:now 86401
                  :parsed {"VER" 0x80000002
                           "SREP" {"MIDP" (wire-time "ff5fd71d148b9e00") "RADI" 10}
                           "CERT" {"DELE" {"MINT" (wire-time "00000000008b9e00")
                                           "MAXT" (wire-time "40420f00008c9e00")}}}}
        result (client/process-time exchange)]
    (is (= 86399999999 (:midp-micros result)))
    (is (= 86399 (:midp result)))
    (is (= 86401 (:maxt result)))
    (is (= 2 (:skew result)))
    (is (= "1s" (:online-key-expires-in result)))
    (is (thrown? clojure.lang.ExceptionInfo
                 (client/process-time (assoc-in exchange [:parsed "SREP" "MIDP"]
                                                (wire-time "ffffffffff8b9e00")))))))

(defn- delegation [certificate]
  (-> certificate tlv/decode-rt-message (get "DELE") tlv/decode-rt-message))

(deftest common-signing-window
  (let [lt (sign/gen-ed25519-kp)]
    ;; Mint one-second delegations at and just before a UTC day boundary.
    (doseq [[start end] [[86400000000 86401000000]
                         [86399999999 86400000000]]]
      (let [certs (at-micros start #(server/mint-new-certificate-map
                                     (.getPrivate lt) {:expires-in-seconds 1}))
            windows (for [v config/supported-versions
                          :let [dele (delegation (get certs v))]]
                      (mapv #(time/timestamp->micros v (e/uint64-le->bigint (get dele %)))
                            ["MINT" "MAXT"]))]
        (is (= [start end] (:validity-micros certs)))
        (is (= [(apply max (map first windows)) (apply min (map second windows))]
               (:validity-micros certs)))))))

(deftest eight-day-delegation
  (let [lt (sign/gen-ed25519-kp)
        certs (at-micros 0
                #(server/mint-new-certificate-map (.getPrivate lt) {:expires-in-seconds 691200}))]
    (doseq [version config/supported-versions]
      (testing (u/long->hex version)
        (let [bs (get certs version)
              dele (delegation bs)
              verified (cert/verify-cert? bs (.getPublic lt) {:version version})]
          (when (some #{version} early)
            (is (= "00000000008b9e00" (u/bytes->hex-string (get dele "MINT"))))
            (is (= "0000000000939e00" (u/bytes->hex-string (get dele "MAXT")))))
          (is (= 0 (:mint verified)))
          (is (= 691200 (:maxt verified)))
          (is (= {:now 0 :exp 691200 :expires-in "8d"}
                 (at-micros 0 #(cert/check-cert-expiration bs {:version version})))))))
    (is (= "8d" (:expires-in (at-micros 0 #(cert/check-cert-expiration (get certs 0x8000000c))))))))

(deftest signed-delegation-boundaries
  (let [lt (sign/gen-ed25519-kp)
        start 86399999999
        end (+ start 1000000)
        certs (at-micros start #(server/mint-new-certificate-map
                                 (.getPrivate lt) {:expires-in-seconds 1}))
        pub (u/bytes->b64 (sign/public-key->raw-pub32 (.getPublic lt)))
        req (request/make-request {:ver [0x80000002]})
        ;; Build replies on both sides of this delegation's boundaries for
        ;; client verification, independently of the server's signing policy.
        fixture {:request-bytes req :cert-map (dissoc certs :validity-micros)}
        exchange (fn [us]
                   (let [{[reply] :replies} (at-micros us #(server/respond fixture))]
                     (client/response->exchange
                      {:request-bytes req :response-bytes {:bytes reply}
                       :server-map {:public-key pub}})))]
    (doseq [us [start (inc start) end]]
      (is (= :ok (client/validate-response (exchange us)))))
    (doseq [us [(dec start) (inc end)]]
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Expired delegation"
                            (client/validate-response (exchange us)))))))

(deftest enforce-signing-window-at-the-sampled-midpoint
  (let [start 1700000000123456
        end   1700000001000000
        lt (sign/gen-ed25519-kp)
        certs (at-micros start #(server/mint-new-certificate-map
                                 (.getPrivate lt) {:expires-in-seconds 1}))
        packet (request/make-request {:ver [0x80000008]})
        errors (atom [])
        on-error (fn [v ex] (swap! errors conj [v (ex-message ex)]))
        single #(server/respond {:request-bytes packet :cert-map certs :on-error on-error})
        batch #(server/batch-respond [packet packet] certs {:on-error on-error})]
    (doseq [us [start (dec end)]]
      (is (= [true] (mapv bytes? (:replies (at-micros us single)))))
      (is (= [true true] (mapv bytes? (:replies (at-micros us batch))))))
    (is (empty? @errors))
    (let [calls (atom 0)]
      (with-redefs [sig/sign-srep (fn [& _] (swap! calls inc) (byte-array 64))]
        (doseq [us [(dec start) end (inc end) (+ end time/micros-per-second)]]
          (reset! errors [])
          (is (= {:replies [nil] :rejected 0 :response-failed 1} (at-micros us single)))
          (is (= {:replies [nil nil] :rejected 0 :response-failed 2} (at-micros us batch)))
          (is (= (repeat 2 [0x80000008 "Midpoint outside the signing window"]) @errors)))
        (is (zero? @calls))))))

(deftest typed-delegations-share-keys-but-use-distinct-contexts
  (let [lt (sign/gen-ed25519-kp)
        certs (server/mint-new-certificate-map (.getPrivate lt))
        draft (tlv/decode-rt-message (certs 0x8000000c))
        rfc (tlv/decode-rt-message (certs 1))]
    (is (u/bytes= (draft "DELE") (rfc "DELE")))
    (is (not (u/bytes= (draft "SIG") (rfc "SIG"))))
    (doseq [[v other] [[1 0x8000000c] [0x8000000c 1]]]
      (is (cert/verify-cert? (certs v) (.getPublic lt) {:version v}))
      (is (nil? (cert/verify-cert? (certs v) (.getPublic lt) {:version other}))))))
