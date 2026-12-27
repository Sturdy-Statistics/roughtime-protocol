(ns roughtime-protocol.srep-test
  (:require
   [clojure.test              :refer [deftest is testing]]
   [roughtime-protocol.util   :refer [u8-ba gen-nonce bytes= bytes->hex-string]]
   [roughtime-protocol.client :as client]
   [roughtime-protocol.srep   :as srep]
   [roughtime-protocol.tlv    :as tlv]
   [roughtime-protocol.endian :as e]
   [roughtime-protocol.merkle :as m]))

(set! *warn-on-reflection* true)

(deftest srep-build-minimal
  (testing "SREP encodes a valid nested TLV with required tags and values"
    ;; 1. Setup deterministic inputs
    (let [opts     {:tree-order :natural
                    :hash-size  32}
          request  (u8-ba 0x52 0x54 0x10 0x20 0x30)
          ver      0x8000000c
          ;; 2. Compute the root manually for the test
          root     (m/compute-root [request] opts)
          ;; 3. Pass the root to the new srep-bytes signature
          srep-bs  (srep/srep-bytes root {:version ver})

          decoded  (tlv/decode-rt-message srep-bs)
          v-VER    (get decoded "VER")
          v-RADI   (get decoded "RADI")
          _v-MIDP  (get decoded "MIDP")
          _v-VERS  (get decoded "VERS")
          v-ROOT   (get decoded "ROOT")]

      ;; Presence and Sizes checks remain the same...
      (is (= (-> decoded keys set) (set ["RADI" "MIDP" "ROOT" "VER" "VERS"])))
      (is (every? #(contains? decoded %) ["VER" "RADI" "MIDP" "VERS" "ROOT"]))
      (is (= 32 (alength ^bytes v-ROOT)))

      ;; Numeric fields match
      (is (= ver (e/uint32-le->long v-VER)))
      (is (= (srep/radi-seconds) (e/uint32-le->long v-RADI)))

      ;; 4. Verify ROOT matches what we passed in
      (is (bytes= root v-ROOT))))

  (testing "SREP for legacy google version"
    ;; 1. Setup deterministic inputs
    (let [opts     {:tree-order :natural
                    :hash-size  64}
          ;;
          request  (u8-ba 0x52 0x54 0x10 0x20 0x30)
          ver      0x00
          ;; 2. Compute the root manually for the test
          root     (m/compute-root [request] opts)
          ;; 3. Pass the root to the new srep-bytes signature
          srep-bs  (srep/srep-bytes root {:version ver})

          decoded  (tlv/decode-rt-message srep-bs)
          v-RADI   (get decoded "RADI")
          _v-MIDP  (get decoded "MIDP")
          v-ROOT   (get decoded "ROOT")]

      ;; Presence and Sizes checks remain the same...
      (is (every? #(contains? decoded %) ["RADI" "MIDP" "ROOT"]))
      (is (= 64 (alength ^bytes v-ROOT)))

      ;; Numeric fields match
      (is (= "80969800" (bytes->hex-string v-RADI)))

      ;; 4. Verify ROOT matches what we passed in
      (is (bytes= root v-ROOT))))

  (testing "SREP for legacy IETF version"
    ;; 1. Setup deterministic inputs
    (let [opts     {:tree-order :natural
                    :hash-size  32}
          ;;
          request  (u8-ba 0x52 0x54 0x10 0x20 0x30)
          ver      0x80000002
          nonce    (gen-nonce {:len 64})
          ;; 2. Compute the root manually for the test
          root     (m/compute-root [request] opts)
          ;; 3. Pass the root to the new srep-bytes signature
          srep-bs  (srep/srep-bytes root {:version ver
                                          :nonce nonce})

          decoded  (tlv/decode-rt-message srep-bs)
          v-RADI   (get decoded "RADI")
          _v-MIDP  (get decoded "MIDP")
          v-ROOT   (get decoded "ROOT")
          v-NONC   (get decoded "NONC")]

      ;; Presence and Sizes checks remain the same...
      (is (= (-> decoded keys set) (set ["RADI" "MIDP" "ROOT" "NONC"])))
      (is (every? #(contains? decoded %) ["RADI" "MIDP" "ROOT" "NONC"]))
      (is (= 32 (alength ^bytes v-ROOT)))

      ;; Numeric fields match
      (is (= "80969800" (bytes->hex-string v-RADI)))
      (is (bytes= v-NONC nonce))

      ;; 4. Verify ROOT matches what we passed in
      (is (bytes= root v-ROOT))))

  (testing "SREP for Cloudflare-era IETF version"
    ;; 1. Setup deterministic inputs
    (let [opts     {:tree-order :natural
                    :hash-size  32}
          ;;
          request  (u8-ba 0x52 0x54 0x10 0x20 0x30)
          ver      0x8000000a
          nonce    (gen-nonce {:len 32})
          ;; 2. Compute the root manually for the test
          root     (m/compute-root [request] opts)
          ;; 3. Pass the root to the new srep-bytes signature
          srep-bs  (srep/srep-bytes root {:version ver
                                          :nonce nonce})

          decoded  (tlv/decode-rt-message srep-bs)
          v-RADI   (get decoded "RADI")
          _v-MIDP  (get decoded "MIDP")
          v-ROOT   (get decoded "ROOT")]

      ;; Presence and Sizes checks remain the same...
      (is (= (-> decoded keys set) (set ["RADI" "MIDP" "ROOT"])))
      (is (every? #(contains? decoded %) ["RADI" "MIDP" "ROOT"]))
      (is (= 32 (alength ^bytes v-ROOT)))

      ;; Numeric fields match
      (is (= (srep/radi-seconds) (e/uint32-le->long v-RADI)))

      ;; 4. Verify ROOT matches what we passed in
      (is (bytes= root v-ROOT)))))

(deftest radius-units
  (testing "The version determines the units even when the magnitude is misleading"
    (doseq [[version raw expected-us] [[0 250000 250000]
                                       [0x80000006 250000 250000]
                                       [0x80000008 1000000 1000000000000]]]
      (let [exchange {:now 1 :parsed {"VER" version
                                     "CERT" {"DELE" {"MINT" 0 "MAXT" 2000000}}
                                     "SREP" {"MIDP" 1000000 "RADI" raw}}}]
        (is (= expected-us (:radi-micros (client/process-time exchange)))))))
  (testing "An explicit :radi is a positive uint32 in wire units"
    (doseq [version [0 0x80000006 0x80000008]]
      (let [root (byte-array (if (zero? version) 64 32))
            encode (fn [r] (-> (srep/srep-bytes root {:version version :radi r})
                               tlv/decode-rt-message (get "RADI") bytes->hex-string))]
        (is (= "01000000" (encode 1)))
        (is (= "ffffffff" (encode 0xffffffff)))
        (doseq [bad [0 -1 1.5 0x100000000]]
          (is (thrown? clojure.lang.ExceptionInfo (encode bad)))))))
  (testing "Converting the default from seconds cannot wrap a uint32"
    (with-redefs [srep/radi-seconds (fn [] 4295)]
      (is (thrown? clojure.lang.ExceptionInfo
                   (srep/srep-bytes (byte-array 32) {:version 0x80000006}))))))

(deftest srep-validations
  (testing "drafts 10 and 11 require a radius of at least three seconds"
    (doseq [v [0x8000000a 0x8000000b]]
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"RADI"
                            (srep/srep-bytes (byte-array 32) {:version v :radi 2})))
      (is (bytes? (srep/srep-bytes (byte-array 32) {:version v :radi 3})))))
  (testing "fails when VERS doesn't include VER"
    ;; Pass a dummy 32-byte root to trigger validation checks
    (is (thrown? clojure.lang.ExceptionInfo
                 (srep/srep-bytes (byte-array 32)
                                  {:version 2})))))
