(ns roughtime-protocol.request-test
  (:require
   [clojure.test               :refer [deftest is testing]]
   [roughtime-protocol.util    :refer [concat-bytes bytes->hex-string]]
   [roughtime-protocol.request :as rq]
   [roughtime-protocol.tlv     :as tlv]
   [roughtime-protocol.packet  :as packet]
   [roughtime-protocol.endian  :as e]
   [roughtime-protocol.config :refer [fiducial-version]]))

(set! *warn-on-reflection* true)

(deftest default-request-is-still-the-typed-draft
  (is (= [0x8000000c] (:client-vers (rq/parse-request (rq/make-request {}))))))

(deftest invalid-outgoing-offers
  (doseq [[label offers]
          [["empty" []]
           ["negative" [-1 1]]
           ["would wrap to v1" [0x100000001]]
           ["fractional ID" [1 2.5]]
           ["Google mixed with IETF" [0 1]]
           ["Google mixed with an unknown version" [0 2]]
           ["no enabled version" [2 0xffffffff]]
           ["incompatible RFC nonce" [1 0x80000001]]
           ["incompatible draft nonces" [0x80000004 0x80000006]]
           ["duplicate in draft 10" [0x8000000a 0x8000000a]]
           ["duplicate unknown ID in draft 11" [2 0x8000000b 2]]
           ["duplicate RFC version" [1 1]]
           ["descending RFC offer" [0x8000000c 1]]
           ["descending typed draft offer" [0x8000000c 2]]
           ["33 entries" (range 1 34)]]]
    (testing label
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"VER" (rq/make-request {:ver offers})))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"VER" (rq/make-request-msg {:ver offers}))))))

(deftest valid-outgoing-offers
  (doseq [offers [[0] [1 0xffffffff] (range 1 33)
                  [0x80000001 0x80000003]
                  [0x80000006 0x80000008 0x8000000c]
                  [0x80000009 0x80000009] ; duplicates allowed before draft 10
                  [0x8000000b 0x8000000a] ; unique, order unrestricted
                  (cons 0x8000000a (range 2 34))]]
    (is (= offers (:client-vers (rq/parse-request (rq/make-request {:ver offers}))))
        (str "Preserve the offer " offers)))
  (is (= 0 (:version (rq/parse-request (rq/make-request {:ver nil}))))
      "An explicit nil still requests bare Google framing"))

(deftest parse-happy
  (testing "valid request with NONC + VER"
    (let [nonce (byte-array 32)         ; zeros OK for test
          versb (concat-bytes (mapv e/long->uint32-le [1 2]))
          msg   (tlv/encode-rt-message {"NONC" nonce
                                        "VER" versb
                                        "TYPE" (e/long->uint32-le 0)
                                        "ZZZZ" (byte-array 1000)}) ; typical padding
          pkt   (packet/encode-packet msg)
          out   (rq/parse-request pkt {:min-size-bytes 1000})]
      (is (= 32 (alength ^bytes (:nonce out))))
      (is (= [1 2] (:client-vers out)))
      (is (= 1 (:version out)) "Ignore unknown version 2 and select RFC v1")
      (is (>= (:message-len out) 1000)))))

(defn- padded-request
  "Pad the message to 1024 bytes so the default size checks pass."
  ^bytes [fields]
  (let [base (tlv/encode-rt-message (assoc fields "ZZZZ" (byte-array 0)))
        pad  (byte-array (- 1024 (alength base)))]
    (packet/encode-packet (tlv/encode-rt-message (assoc fields "ZZZZ" pad)))))

(deftest parse-errors
  (let [valid {"NONC" (byte-array 32)
               "VER"  (e/u32-list->bytes [fiducial-version])
               "TYPE" rq/REQUEST-TYPE}
        with-versions #(assoc valid "VER" (e/u32-list->bytes %))]
    (is (= fiducial-version (:version (rq/parse-request (padded-request valid)))))
    (doseq [[label fields error]
            [["missing nonce" (dissoc valid "NONC") #"Missing NONC"]
             ;; TLV values are padded to a multiple of four bytes on encoding.
             ["short nonce" (assoc valid "NONC" (byte-array 28)) #"NONC has incorrect length"]
             ["long nonce" (assoc valid "NONC" (byte-array 64)) #"NONC has incorrect length"]
             ["missing version" (dissoc valid "VER") #"Missing VER"]
             ["empty version list" (with-versions []) #"VER must contain"]
             ["framed request with legacy nonce and no version"
              {"NONC" (byte-array 64)} #"Missing VER"]
             ["framed request cannot select a bare Google reply"
              {"NONC" (byte-array 64) "VER" (e/u32-list->bytes [0])} #"VER cannot select Google"]
             ["duplicate versions" (with-versions [fiducial-version fiducial-version])
              #"VER must be strictly ascending"]
             ["descending versions" (with-versions [fiducial-version 0x80000008])
              #"VER must be strictly ascending"]
             ["too many versions" (with-versions (range 0x80000001 0x80000022))
              #"VER must contain 1..32"]
             ["missing type" (dissoc valid "TYPE") #"TYPE must be 0 in a request"]
             ["response type" (assoc valid "TYPE" (e/long->uint32-le 1))
              #"TYPE must be 0 in a request"]]]
      (testing label
        (let [pkt (padded-request fields)]
          (is (= 1036 (alength pkt)))
          (is (thrown-with-msg? clojure.lang.ExceptionInfo error (rq/parse-request pkt))))))

    (testing "min-size policy"
      (let [pkt (packet/encode-packet (tlv/encode-rt-message valid))]
        (is (thrown-with-msg? clojure.lang.ExceptionInfo #"smaller than minimum size policy"
                              (rq/parse-request pkt)))))))

(deftest parse-legacy-google
  (testing "valid Google-style request (64-byte nonce, no VER/TYPE)"
    (let [nonce (byte-array 64)
          ;; Use the helper to ensure correct PAD\xff tag and 1024 byte size
          pkt   (rq/make-request {:ver      [0x00]
                                  :nonce    nonce
                                  :msg-size 1024})
          out   (rq/parse-request pkt {:min-size-bytes 1024})]
      (is (= 64 (alength ^bytes (:nonce out))))
      (is (= 0 (:version out)) "Should identify as Google Protocol (0)")
      (is (= [0] (:client-vers out)))
      (is (>= (:message-len out) 1012)))))

(deftest version-negotiation-scenarios
  (testing "client sends multiple versions including one we support"
    (let [nonce (byte-array 32)
          vers  [0x80000008 0x8000000c 0x800000ff]
          msg   (rq/make-request-msg {:ver vers :nonce nonce})
          pkt   (packet/encode-packet msg)
          out   (rq/parse-request pkt)]
      (is (= 0x8000000c (:version out)) "Should pick the highest supported overlap")
      (is (= 32 (alength ^bytes (:nonce out))))))

  (testing "client sends only unsupported versions"
    (let [pkt (padded-request {"NONC" (byte-array 32)
                               "TYPE" rq/REQUEST-TYPE
                               "VER" (e/u32-list->bytes [0x80000005 0x80000007])})]
      ;; should default to 0x8000000c
      (is (= fiducial-version (:version (rq/parse-request pkt)))))))

(deftest rfc-version-offer-limits
  ;; Build the VER field directly so the client cannot normalize a bad offer.
  (let [parse (fn [offers]
                (rq/parse-request (padded-request {"NONC" (byte-array 32)
                                                   "TYPE" rq/REQUEST-TYPE
                                                   "VER" (e/u32-list->bytes offers)})))]
    (let [offers (vec (range 1 33))
          parsed (parse offers)]
      (is (= offers (:client-vers parsed)) "All 32 entries survive decoding")
      (is (= 1 (:version parsed)) "Select v1 alongside 31 unknown versions"))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"VER must contain 1\.\.32"
                          (parse (range 1 34))))
    (doseq [offers [[1 1] [1 2 2] [2 1] [0x8000000c 1]]]
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"VER must be strictly ascending"
                            (parse offers))
          (str "Reject duplicate or descending entries in " offers)))))

(deftest distinct-version-offers-in-drafts-10-and-11
  (let [parse (fn [offers]
                (rq/parse-request (padded-request {"NONC" (byte-array 32)
                                                   "VER" (e/u32-list->bytes offers)})))]
    (doseq [v [0x8000000a 0x8000000b]]
      (testing (format "negotiated version 0x%08x" v)
        (doseq [offers [[v v] [0x80000008 v 0x80000008] [0x800000ff v 0x800000ff]]]
          (is (thrown-with-msg? clojure.lang.ExceptionInfo #"VER.*duplicate" (parse offers))
              (str offers)))
        (let [offers [v 0x80000008]
              {:keys [version client-vers]} (parse offers)]
          (is (= v version))
          (is (= offers client-vers) "Unique offers may be out of order"))))
    (testing "draft 09 retains its earlier behavior"
      (is (= 0x80000009 (:version (parse [0x80000009 0x80000009])))))))

(deftest padding-tag-interop
  (testing "Google requests can be padded with PAD\\xff"
    (let [g-tag (byte-array [(byte \P) (byte \A) (byte \D) (unchecked-byte 0xff)])
          nonce (byte-array 64)
          msg   (tlv/encode-rt-message {"NONC" nonce
                                        g-tag (byte-array 944)})
          out   (rq/parse-request msg)]
      (is (= 0 (:version out)))

      (let [k (->> (:message out)
                   keys
                   (remove #(= java.lang.String (type %)))
                   first
                   bytes->hex-string)]
        (is (= (bytes->hex-string g-tag) k)
            "Should correctly preserve the legacy padding tag")))))

(deftest google-nonce-length-enforcement
  (let [msg (tlv/encode-rt-message {"NONC" (byte-array 32) "PAD" (byte-array 976)})]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"NONC has incorrect length"
                          (rq/parse-request msg)))))
