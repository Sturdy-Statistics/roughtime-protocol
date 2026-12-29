(ns roughtime-protocol.p384-server-test
  (:require [clojure.test :refer [deftest is testing]]
            [roughtime-protocol.cert :as cert]
            [roughtime-protocol.client :as client]
            [roughtime-protocol.compat :as compat]
            [roughtime-protocol.endian :as e]
            [roughtime-protocol.p384 :as p384]
            [roughtime-protocol.packet :as packet]
            [roughtime-protocol.request :as request]
            [roughtime-protocol.server :as server]
            [roughtime-protocol.sig :as sig]
            [roughtime-protocol.sign :as ed]
            [roughtime-protocol.srv :as srv]
            [roughtime-protocol.tlv :as tlv]
            [roughtime-protocol.util :as u])
  (:import (java.security KeyFactory KeyPair KeyPairGenerator Signature)
           (java.security.spec ECGenParameterSpec)
           (org.bouncycastle.jce ECNamedCurveTable)
           (org.bouncycastle.jce.spec ECPrivateKeySpec)))

(set! *warn-on-reflection* true)

(def ^:private version 0x80000384)

(defn- ec-pair ^KeyPair [curve]
  (let [generator (KeyPairGenerator/getInstance "EC" "BC")]
    (.initialize generator (ECGenParameterSpec. curve))
    (.generateKeyPair generator)))

(deftest load-private-key
  (let [pair (p384/gen-key-pair)
        encoded #(.getEncoded (.getPrivate ^KeyPair %))
        loaded (p384/pkcs8->private-key (encoded pair))
        data (byte-array [1 2 3])
        opts {:version version}]
    (is (sig/verify-dele? data (.getPublic pair) (sig/sign-dele data loaded opts) opts))
    (doseq [bad [(encoded (ec-pair "secp256r1")) (encoded (ed/gen-ed25519-kp)) (byte-array 8)]]
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"P-384"
                            (p384/pkcs8->private-key bad))))))

(deftest rfc6979-known-answer
  ;; Public test key and SHA-384 "sample" from RFC 6979 Appendix A.2.6.
  ;; https://www.rfc-editor.org/rfc/rfc6979.html#appendix-A.2.6
  ;; The published S is high. Roughtime encodes n - S in the second half.
  (let [x (BigInteger. (str "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA"
                            "9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5") 16)
        spec (ECPrivateKeySpec. x (ECNamedCurveTable/getParameterSpec "secp384r1"))
        key (.generatePrivate (KeyFactory/getInstance "EC" "BC") spec)
        signature (p384/sign-with-context (byte-array 0) (.getBytes "sample" "US-ASCII") key)]
    (is (= (str "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa7"
                "3d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46"
                "6610b514ea0e87315e01bf24d9fcec70ecf18bf5e69dbad9"
                "a727ea302393848fb4f04c6cd0423fdc7169525094629eab")
           (u/bytes->hex-string signature)))))

(deftest deterministic-signatures
  (let [pair (p384/gen-key-pair)
        private (.getPrivate pair)
        public (.getPublic pair)
        data (byte-array [0 1 2 3])
        opts {:version version}]
    (doseq [[tag sign verify] [[:dele sig/sign-dele sig/verify-dele?]
                               [:srep sig/sign-srep sig/verify-srep?]]]
      (testing (name tag)
        (let [signature (sign data private opts)
              jdk (Signature/getInstance "SHA384withECDSAinP1363Format" "SunEC")]
          (is (= 96 (count signature)))
          (is (u/bytes= signature (sign data private opts)))
          (is (verify data public signature opts) "BC verifier also requires low S")
          (.initVerify jdk public)
          (.update jdk ^bytes (tag (compat/signature-contexts version)))
          (.update jdk data)
          (is (.verify jdk ^bytes signature)))))
    (is (not (sig/verify-dele? data public (sig/sign-srep data private opts) opts)))
    (is (thrown? clojure.lang.ExceptionInfo
                 (sig/sign-srep data (.getPrivate (ec-pair "secp256r1")) opts)))))

(deftest fresh-delegation
  (let [lt (p384/gen-key-pair)
        online (p384/gen-key-pair)
        opts {:version version :mint-micros 1700000000123456 :maxt-micros 1700003600123456}
        issue #(cert/make-certificate (.getPublic ^KeyPair %1) (.getPrivate ^KeyPair %2) opts)
        packet (issue online lt)
        {:keys [pubk mint maxt]} (cert/verify-cert? packet (.getPublic lt) opts)]
    (is (= 96 (count (get (tlv/decode-rt-message packet) "SIG"))))
    (is (= 52 (count pubk)))
    (is (= (.getPublic online) (p384/decode-public-key pubk)))
    (is (thrown? clojure.lang.ExceptionInfo (cert/dele-bytes nil 1 2)))
    (is (thrown? clojure.lang.ExceptionInfo (cert/dele-bytes pubk 1 2)))
    (is (thrown? clojure.lang.ExceptionInfo (cert/dele-bytes (byte-array 52) 1 2 opts)))
    (is (= [1700000000 1700003600] [mint maxt]))
    (is (nil? (cert/verify-cert? packet (.getPublic online) opts)))
    (is (nil? (cert/verify-cert? packet (.getPublic lt) {:version 1})))
    (doseq [wrong [(ed/gen-ed25519-kp) (ec-pair "secp256r1")]]
      (is (thrown? clojure.lang.ExceptionInfo (issue wrong lt)))
      (is (thrown? clojure.lang.ExceptionInfo (issue online wrong))))))

(deftest mismatched-signing-keys
  (doseq [[v expected generate other]
          [[1 #"Ed25519" ed/gen-ed25519-kp p384/gen-key-pair]
           [version #"P-384" p384/gen-key-pair ed/gen-ed25519-kp]]]
    (testing (u/long->hex v)
      (let [^KeyPair lt (generate)
            ^KeyPair online (generate)
            ^KeyPair wrong (other)
            opts {:version v :mint-seconds 1700000000 :maxt-seconds 1700003600}
            issue #(cert/make-certificate (.getPublic ^KeyPair %1) (.getPrivate ^KeyPair %2) opts)
            certificate (issue online lt)
            data (byte-array [1 2 3])]
        (is (thrown-with-msg? clojure.lang.ExceptionInfo expected (issue wrong lt)))
        (is (thrown-with-msg? clojure.lang.ExceptionInfo expected (issue online wrong)))
        (is (nil? (cert/verify-cert? certificate (.getPublic wrong) opts)))
        (is (some? (cert/verify-cert? certificate (.getPublic lt) opts)))
        (doseq [[sign verify pair] [[sig/sign-dele sig/verify-dele? lt]
                                    [sig/sign-srep sig/verify-srep? online]]]
          (let [signature (sign data (.getPrivate ^KeyPair pair) opts)]
            (is (thrown-with-msg? clojure.lang.ExceptionInfo expected
                                  (sign data (.getPrivate wrong) opts)))
            (is (false? (verify data (.getPublic wrong) signature opts)))
            (is (true? (verify data (.getPublic ^KeyPair pair) signature opts)))))))))

(deftest ed25519-helpers-reject-p384-keys
  (let [pair (p384/gen-key-pair)
        private (.getPrivate pair)
        data (byte-array [1 2 3])
        signature (ed/sign data (.getPrivate (ed/gen-ed25519-kp)))]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Ed25519" (ed/sign data private)))
    (is (false? (ed/verify data (.getPublic pair) signature)))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Ed25519" (ed/private-key->raw-seed32 private)))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Ed25519"
                          (server/mint-new-certificate-map private)))))

(deftest single-identity
  (let [lt (p384/gen-key-pair)
        pub (.getPublic lt)
        mint #(server/mint-p384-certificate-map lt {:expires-in-seconds 60})
        certs (with-redefs [u/now-micros (fn ^long [] 1700000000123456)] (mint))
        info (cert/verify-cert? (certs version) pub {:version version})
        renewed (mint)
        proof (sig/sign-srep (byte-array 1) (:online-prv!! certs) {:version version})]
    (is (= [version] (filter integer? (keys certs))))
    (is (= [1700000000 1700000060] [(:mint info) (:maxt info)]))
    (is (= [1700000000000000 1700000060000000] (:validity-micros certs)))
    (is (u/bytes= (srv/srv-value (p384/encode-public-key pub)) (:srv certs)))
    (is (u/bytes= (:srv renewed) (:srv certs)))
    (is (not= (:online-prv!! renewed) (:online-prv!! certs)))
    (is (sig/verify-srep? (byte-array 1) (p384/decode-public-key (:pubk info))
                          proof {:version version}))
    (doseq [seconds [0 -1 3/2]]
      (is (thrown? clojure.lang.ExceptionInfo
                   (server/mint-p384-certificate-map lt {:expires-in-seconds seconds}))))
    (is (thrown? clojure.lang.ExceptionInfo
                 (server/mint-p384-certificate-map (ed/gen-ed25519-kp))))
    (is (thrown? clojure.lang.ExceptionInfo
                 (server/mint-p384-certificate-map
                  (KeyPair. pub (.getPrivate (p384/gen-key-pair))))))))

(defn- check-reply [raw packet reply expected-index]
  (let [exchange (client/response->exchange
                  {:request-bytes packet :response-bytes {:bytes reply}
                   :server-map {:version-no version :public-key-type "ecdsa-p384"
                                :public-key (u/bytes->b64 raw)}})]
    (is (= [version] (get-in exchange [:parsed "SREP" "VERS"])))
    (is (= expected-index (get-in exchange [:parsed "INDX"])))
    (is (= :ok (client/validate-response exchange)))))

(deftest select-only-the-configured-identity
  (let [lt (p384/gen-key-pair)
        raw (p384/encode-public-key (.getPublic lt))
        certs (server/mint-p384-certificate-map lt)
        packet (request/make-request {:ver [version] :public-key raw})
        respond #(server/respond {:request-bytes packet :cert-map %})
        message (:message (packet/decode-packet packet))
        offer #(packet/encode-packet (tlv/encode-rt-message
                                      (assoc message "VER" (e/u32-list->bytes %))))]
    (is (= [version] (compat/advertised-versions version)))
    (let [{:keys [replies rejected response-failed]} (respond certs)]
      (is (= [0 0] [rejected response-failed]))
      (when (is (= 500 (count (first replies))))
        (check-reply raw packet (first replies) 0)))
    (testing "only a sorted offer including P-384 is eligible, with optional matching SRV"
      (let [packets [(request/make-request {:ver [0]})
                     (request/make-request {:ver [1]})
                     (offer [1 version])
                     (offer [version 1])
                     (offer [version version])
                     (offer [0x90000000])
                     (request/make-request {:ver [version] :public-key (byte-array 52)})
                     (request/make-request {:ver [version]})]
            {:keys [replies rejected response-failed]} (server/batch-respond packets certs)]
        (is (= [6 0] [rejected response-failed]))
        (when (is (= [false false true false false false false true] (mapv bytes? replies)))
          ;; Only slots 2 and 7 contribute leaves. Slot 7 offered P-384 alone.
          (check-reply raw (packets 7) (replies 7) 1))))
    (testing "a missing delegation is a signing failure"
      (is (= {:replies [nil] :rejected 0 :response-failed 1}
             (respond (dissoc certs version)))))
    (testing "sign only within the half-open delegation window"
      (let [[start end] (:validity-micros certs)]
        (doseq [t [(dec start) start (dec end) end]]
          (with-redefs [u/now-micros (fn ^long [] t)]
            (is (= (if (<= start t (dec end)) 0 1)
                   (:response-failed (respond certs))))))))))

(deftest one-signature-per-batch
  (let [lt (p384/gen-key-pair)
        raw (p384/encode-public-key (.getPublic lt))
        certs (server/mint-p384-certificate-map lt)
        packets (mapv #(request/make-request {:ver [version] :msg-size % :public-key raw})
                      (take 256 (cycle [1012 1024])))
        calls (atom 0)
        sign sig/sign-srep
        {:keys [replies rejected response-failed]}
        (with-redefs [sig/sign-srep (fn [& args] (swap! calls inc) (apply sign args))]
          (server/batch-respond packets certs))]
    (is (= 1 @calls))
    (is (= [0 0] [rejected response-failed]))
    (when (and (is (= 256 (count replies)))
               (is (every? #(= 756 (count %)) replies)))
      (doseq [i (range (count packets))]
        (testing (str "reply " i)
          (check-reply raw (packets i) (replies i) i))))))
