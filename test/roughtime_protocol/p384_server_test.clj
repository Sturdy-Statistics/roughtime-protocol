(ns roughtime-protocol.p384-server-test
  (:require [clojure.test :refer [deftest is testing]]
            [roughtime-protocol.cert :as cert]
            [roughtime-protocol.compat :as compat]
            [roughtime-protocol.p384 :as p384]
            [roughtime-protocol.server :as server]
            [roughtime-protocol.sig :as sig]
            [roughtime-protocol.sign :as ed]
            [roughtime-protocol.srv :as srv]
            [roughtime-protocol.tlv :as tlv]
            [roughtime-protocol.util :as u])
  (:import (java.security KeyPair KeyPairGenerator Signature)
           (java.security.spec ECGenParameterSpec)))

(set! *warn-on-reflection* true)

(def ^:private version 0x80000384)

(defn- ec-pair ^KeyPair [curve]
  (let [generator (KeyPairGenerator/getInstance "EC" "BC")]
    (.initialize generator (ECGenParameterSpec. curve))
    (.generateKeyPair generator)))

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
    (is (thrown? clojure.lang.ExceptionInfo (cert/dele-bytes pubk 1 2)))
    (is (thrown? clojure.lang.ExceptionInfo (cert/dele-bytes (byte-array 52) 1 2 opts)))
    (is (= [1700000000 1700003600] [mint maxt]))
    (is (nil? (cert/verify-cert? packet (.getPublic online) opts)))
    (is (nil? (cert/verify-cert? packet (.getPublic lt) {:version 1})))
    (doseq [wrong [(ed/gen-ed25519-kp) (ec-pair "secp256r1")]]
      (is (thrown? clojure.lang.ExceptionInfo (issue wrong lt)))
      (is (thrown? clojure.lang.ExceptionInfo (issue online wrong))))))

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
