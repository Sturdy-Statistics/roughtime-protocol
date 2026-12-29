(ns roughtime-protocol.p384-server-test
  (:require [clojure.test :refer [deftest is testing]]
            [roughtime-protocol.compat :as compat]
            [roughtime-protocol.sig :as sig]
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
  (let [pair (ec-pair "secp384r1")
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
