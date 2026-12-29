(ns roughtime-protocol.wire-test
  (:require
   [clojure.test :refer [deftest is testing]]
   [roughtime-protocol.client :as client]
   [roughtime-protocol.config :as config]
   [roughtime-protocol.endian :as e]
   [roughtime-protocol.packet :as packet]
   [roughtime-protocol.request :as request]
   [roughtime-protocol.server :as server]
   [roughtime-protocol.sig :as sig]
   [roughtime-protocol.sign :as sign]
   [roughtime-protocol.tlv :as tlv]
   [roughtime-protocol.util :as u]))

(set! *warn-on-reflection* true)

(defn- respond [request-bytes]
  (let [lt (sign/gen-ed25519-kp)
        cert-map (server/mint-new-certificate-map (.getPrivate lt))
        {[reply] :replies} (server/respond {:request-bytes request-bytes :cert-map cert-map})]
    {:version (:version (request/parse-request request-bytes))
     :request-bytes request-bytes
     :response-bytes {:bytes reply}
     :server-map {:public-key (:b64 (sign/format-public-key (.getPublic lt)))}
     :online-key (:online-prv!! cert-map)}))

(defn- raw-response [reply]
  (:message (packet/decode-packet (get-in reply [:response-bytes :bytes]) {:min-size-bytes 0})))

(defn- packet-with-offers
  "Simulate a peer sending a VER list our own client would never issue."
  [version offers]
  (-> (request/make-request-msg {:ver [version]})
      tlv/decode-rt-message
      (assoc "VER" (e/u32-list->bytes offers))
      tlv/encode-rt-message
      packet/encode-packet))

(deftest signed-exchange-with-extensions
  (doseq [v [1 0x8000000c]]
    (let [value (u/u8-ba 1 2 3 4)
          req (-> (request/make-request-msg {:ver [v]})
                  tlv/decode-rt-message
                  (assoc "DEMO" value)
                  tlv/encode-rt-message
                  packet/encode-packet)
          reply (respond req)
          raw (raw-response reply)
          srep (-> (get raw "SREP") tlv/decode-rt-message
                   (assoc "EXTN" value) tlv/encode-rt-message)
          response (-> raw
                       (assoc "DEMO" value "SREP" srep "SIG" (sig/sign-srep srep (:online-key reply) {:version v}))
                       tlv/encode-rt-message
                       packet/encode-packet)
          exchange (client/response->exchange (assoc-in reply [:response-bytes :bytes] response))]
      (is (= :ok (client/validate-response exchange)))
      (doseq [path [[:request "DEMO"] [:parsed "DEMO"] [:parsed "SREP" "EXTN"]]]
        (is (u/bytes= value (get-in exchange path))))
      (is (= ["01020304"] (get-in (tlv/print-rt-message-recursive (:parsed exchange))
                                  ["SREP" "EXTN"]))))))

(deftest request-version-lists
  (doseq [offers [[config/fiducial-version] [0x80000008 config/fiducial-version]
                  [config/fiducial-version 0xffffffff]]]
    (testing (str "offered " offers)
      (let [exchange (-> (request/make-request {:ver offers}) respond client/response->exchange)
            srep (get-in exchange [:parsed "SREP"])]
        (is (= offers (get-in exchange [:request "VER"])))
        (is (= (mapv #(format "0x%08x" %) offers)
               (get (tlv/print-rt-message-recursive (:request exchange)) "VER")))
        (is (= config/fiducial-version (get srep "VER")))
        (is (= config/supported-versions (get srep "VERS")))
        (is (= :ok (client/validate-response exchange)))
        (is (= config/fiducial-version (:response-version (client/process-time exchange))))))))

(defn- check-negotiated-reply [exchange offers expected]
  (is (= offers (get-in exchange [:request "VER"])))
  ;; A correctly signed fallback also validates. Check what was actually signed
  ;; and what the client reports after verification.
  (when (is (= :ok (client/validate-response exchange)))
    (let [srep (get-in exchange [:parsed "SREP"])
          versions (srep "VERS")]
      (is (= expected (srep "VER")))
      (is (= expected (:response-version (client/process-time exchange))))
      (is (<= 1 (count versions) 32))
      (is (apply < versions))
      (is (some #{(srep "VER")} versions))
      (when (= 1 (srep "VER"))
        (is (not-any? zero? versions) "RFC VERS excludes the internal Google ID")))))

(deftest signed-version-negotiation
  ;; Use explicit wire IDs. RFC v1 is preferred even though it sorts first.
  (doseq [[offers expected] [[[1] 1]
                             [[0x8000000c] 0x8000000c]
                             [[1 0x8000000c] 1]
                             [[1 2] 1]
                             [[2 0x8000000c] 0x8000000c]]]
    (testing (str "offered " (mapv u/long->hex offers))
      (let [packet (request/make-request {:ver offers})]
        (is (= expected (:version (request/parse-request packet))))
        (check-negotiated-reply (client/response->exchange (respond packet)) offers expected)))))

(deftest joint-offer-to-draft-only-server
  (let [offers [1 0x8000000c]
        packet (request/make-request {:ver offers})
        ;; Restrict only the server. The client constructs and verifies the
        ;; exchange with its normal set of supported versions.
        reply (with-redefs [config/supported-versions [0x8000000c]
                            config/supported-versions-set #{0x8000000c}]
                (is (= 0x8000000c (:version (request/parse-request packet))))
                (respond packet))
        exchange (client/response->exchange reply)]
    (check-negotiated-reply exchange offers 0x8000000c)
    (is (= [0x8000000c] (get-in exchange [:parsed "SREP" "VERS"])))))

(deftest request-framing-follows-the-negotiated-format
  (let [offers [1 0x80000008 0x8000000c]
        packet (request/make-request {:ver offers})]
    (is (= (alength packet) (:packet-len (packet/decode-packet packet))))
    (is (= offers (:client-vers (request/parse-request packet))))
    (is (= :ok (client/validate-response (client/response->exchange (respond packet)))))))

(deftest response-ver-remains-a-single-word
  (let [versions (e/u32-list->bytes [0x80000008 config/fiducial-version])]
    (doseq [message [{"VER" versions} {"SREP" (tlv/encode-rt-message {"VER" versions})}]]
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"requires exactly 4 bytes"
                            (tlv/decode-rt-message-recursive message))))))

(defn- change-field
  "Change one field in the wire message. nil removes the field."
  [message [tag & more] value]
  (cond
    more (update message tag #(-> % tlv/decode-rt-message
                                  (change-field more value) tlv/encode-rt-message))
    (nil? value) (dissoc message tag)
    :else (assoc message tag value)))

(defn- edited-reply [reply path value]
  (let [{:keys [packet-len message]}
        (packet/decode-packet (get-in reply [:response-bytes :bytes]) {:min-size-bytes 0})
        changed (change-field message path value)
        ;; Keep the signature valid when exercising the contents of SREP.
        signed (if (and (= "SREP" (first path)) (get changed "SREP"))
                 (assoc changed "SIG" (sig/sign-srep (get changed "SREP") (:online-key reply)
                                                     {:version (:version reply)}))
                 changed)
        bytes (cond-> (tlv/encode-rt-message signed) packet-len packet/encode-packet)]
    (assoc-in reply [:response-bytes :bytes] bytes)))

(defn- result [reply]
  (try
    (client/validate-response (client/response->exchange reply))
    (catch clojure.lang.ExceptionInfo ex
      (or (:field (ex-data ex)) (ex-message ex)))))

(deftest request-key-requires-enabled-version
  (let [server (config/ecosystem "SturdyStatistics-v1")]
    (doseq [v [0x80000005 0x80000007]]
      (testing (u/long->hex v)
        (let [peer (assoc server :version-no v)]
          (when-let [ex (is (thrown? clojure.lang.ExceptionInfo (client/parse-request-key peer)))]
            (is (= :version-no (:field (ex-data ex))))
            (is (= v (:version-no (ex-data ex)))))
          (is (thrown-with-msg? clojure.lang.ExceptionInfo #":version-no"
                                (client/parse-request-key (assoc peer :public-key "not base64!")))
              "Check the version before decoding the key"))))
    (is (some? (:key (client/parse-request-key (assoc server :version-no 0x80000006))))
        "Draft 06 remains enabled")))

(deftest invalid-server-keys
  (let [reply (respond (request/make-request {:ver [0]}))]
    (doseq [pin [nil 42 "not base64!" "AA==" (u/bytes->b64 (byte-array 32))]]
      (testing (str "invalid server key " (pr-str pin))
        (is (thrown-with-msg? clojure.lang.ExceptionInfo #"public-key"
                              (client/build-request-packet {:version-no 0 :public-key pin} nil)))
        (is (= :public-key (result (assoc-in reply [:server-map :public-key] pin))))))
    (let [other (:b64 (sign/format-public-key (.getPublic (sign/gen-ed25519-kp))))]
      (is (= "Invalid delegation signature" (result (assoc-in reply [:server-map :public-key] other)))))))

(deftest typed-version-selection
  ;; Our server falls back to the typed format for these offers. Change only
  ;; the signed server list to simulate a peer that also supports draft 07.
  (doseq [offers [[0x80000007] [0x80000005 0x80000007]]]
    (testing (str "offered " offers)
      (let [reply (respond (packet-with-offers config/fiducial-version offers))
            versions (e/u32-list->bytes [0x80000007 config/fiducial-version])
            skipped (edited-reply reply ["SREP" "VERS"] versions)]
        (is (= :ok (result reply)) "No shared version permits a fallback")
        (is (= "VER" (result skipped)) "The server skipped a shared version")))))

(defn- wrong-framing [version ^bytes datagram]
  ;; Change only the envelope, leaving the original TLV and signatures intact.
  (if (zero? version)
    (packet/encode-packet datagram)
    (u/slice datagram config/packet-header-size (alength datagram))))

(deftest framing-by-version
  (doseq [v config/supported-versions]
    (testing (format "version 0x%08x" v)
      (let [req (request/make-request {:ver [v] :msg-size 1024})
            reply (respond req)
            bad-req (wrong-framing v req)
            bad-reply (update-in reply [:response-bytes :bytes] #(wrong-framing v %))
            request-error (if (zero? v) "Missing VER in IETF request"
                              "Missing ROUGHTIM header in IETF request")]
        (is (= :ok (result reply)))
        ;; A stripped request still meets the packet size floor.
        (is (>= (alength ^bytes bad-req) 1024))
        (is (thrown-with-msg? clojure.lang.ExceptionInfo (re-pattern request-error)
                              (request/parse-request bad-req)))
        (is (= request-error (result (assoc reply :request-bytes bad-req))))
        (is (= (if (zero? v) "Unexpected ROUGHTIM header in Google response"
                   "Missing ROUGHTIM header in IETF response")
               (result bad-reply)))))))

(deftest malformed-framing-in-a-batch
  (let [certs (server/mint-new-certificate-map (.getPrivate (sign/gen-ed25519-kp)))
        google (request/make-request {:ver [0]})
        raw (request/make-request-msg {:ver [0x80000008]})
        ietf (packet/encode-packet raw)
        requests [google raw (packet/encode-packet google) ietf]]
    (is (= {:replies [nil] :rejected 1 :response-failed 0}
           (server/respond {:request-bytes raw :cert-map certs})))
    (is (= {:replies [true false false true] :rejected 2 :response-failed 0}
           (update (server/batch-respond requests certs) :replies #(mapv bytes? %))))))

(deftest duplicate-version-offers-in-a-batch
  (let [certs (server/mint-new-certificate-map (.getPrivate (sign/gen-ed25519-kp)))
        v10 0x8000000a
        v11 0x8000000b
        requests [(request/make-request {:ver [v10]})
                  (packet-with-offers v10 [v10 v10])
                  (packet-with-offers v11 [v10 v11 v10])
                  (request/make-request {:ver [v11 v10]})]]
    (is (= {:replies [true false false true] :rejected 2 :response-failed 0}
           (update (server/batch-respond requests certs) :replies #(mapv bytes? %))))))

(deftest response-layout-by-version
  (doseq [v config/supported-versions]
    (testing (format "version 0x%08x" v)
      (let [reply (respond (request/make-request {:ver [v]}))
            nonce-path (if (#{0x80000001 0x80000002} v) ["SREP" "NONC"] ["NONC"])
            typed? (#{1 0x8000000c} v)
            ver-path (if typed? ["SREP" "VER"] ["VER"])]
        (is (= :ok (result reply)))
        (when (pos? v)
          (is (= "NONC" (result (edited-reply reply nonce-path nil))))
          (is (= "VER" (result (edited-reply reply ver-path nil)))))
        (is (= (if typed? "TYPE" :ok) (result (edited-reply reply ["TYPE"] nil))))))))

(deftest typed-response-fields
  (doseq [ver [1 0x8000000c]
          :let [reply (respond (request/make-request {:ver [ver]}))]]
    (doseq [[path value] [[["TYPE"] nil]
                          [["TYPE"] (e/long->uint32-le 0)]
                          [["NONC"] (byte-array 32)]
                          [["SREP" "RADI"] nil]
                          [["SREP" "RADI"] (e/long->uint32-le 0)]
                          [["SREP" "VER"] (e/long->uint32-le 0x80000008)]
                          [["SREP" "VER"] (e/long->uint32-le 0x800000ff)]
                          [["VER"] (e/long->uint32-le ver)]
                          [["SREP" "VERS"] nil]]]
      (testing (str path)
        (is (= (peek path) (result (edited-reply reply path value))))))
    (doseq [versions [[] [0x80000008] [ver ver] [0x8000000c 1]
                      (range 0x80000001 0x80000022)]]
      (testing (str "invalid VERS " versions)
        (is (= "VERS" (result (edited-reply reply ["SREP" "VERS"] (e/u32-list->bytes versions)))))))
    (when (= 1 ver)
      (is (= "VERS" (result (edited-reply reply ["SREP" "VERS"] (e/u32-list->bytes [0 1]))))))
    (is (= :ok (result (edited-reply reply ["SREP" "VERS"] (e/u32-list->bytes [ver])))))))

(deftest version-specific-radius
  (doseq [[v minimum] [[1 1] [0x8000000a 3] [0x8000000b 3] [0x8000000c 1]]]
    (let [reply (respond (request/make-request {:ver [v]}))
          with-radius #(edited-reply reply ["SREP" "RADI"] (e/long->uint32-le %))]
      (is (= :ok (result (with-radius minimum))))
      (is (= "RADI" (result (with-radius (dec minimum))))))))

(deftest malformed-fields-fail-before-verification
  (doseq [v [1 0x8000000c]
          :let [reply (respond (request/make-request {:ver [v]}))
                unexpected (fn [& _] (throw (ex-info "Reached signature verification" {})))]]
    (with-redefs [sig/verify-srep? unexpected
                  sig/verify-dele? unexpected]
      (doseq [path [["SIG"] ["INDX"] ["PATH"] ["CERT"] ["CERT" "SIG"] ["CERT" "DELE"]
                    ["CERT" "DELE" "MINT"] ["CERT" "DELE" "MAXT"] ["CERT" "DELE" "PUBK"]
                    ["SREP"] ["SREP" "MIDP"] ["SREP" "ROOT"] ["SREP" "RADI"]
                    ["SREP" "VER"] ["SREP" "VERS"] ["NONC"] ["TYPE"]]]
        (testing (str "missing " path)
          (is (= (peek path) (result (edited-reply reply path nil))))))
      (doseq [[path value] [[["SIG"] (byte-array 60)]
                            [["CERT" "SIG"] (byte-array 68)]
                            [["CERT" "DELE" "PUBK"] (byte-array 28)]
                            [["CERT" "DELE" "PUBK"] (byte-array 32)]
                            [["SREP" "ROOT"] (byte-array 64)]
                            [["SREP" "MIDP"] (byte-array 4)]
                            [["SREP" "RADI"] (byte-array 8)]
                            [["TYPE"] (byte-array 8)]
                            [["NONC"] (byte-array 64)]
                            [["PATH"] (byte-array 4)]
                            [["PATH"] (byte-array (* 33 32))]
                            [["INDX"] (e/long->uint32-le 1)]]]
        (testing (str "malformed " path)
          (is (= (peek path) (result (edited-reply reply path value)))))))))

(deftest misplaced-response-fields
  (doseq [[v from to] [[0x80000002 ["SREP" "NONC"] ["NONC"]]
                       [0x80000003 ["NONC"] ["SREP" "NONC"]]
                       [0x8000000b ["VER"] ["SREP" "VER"]]
                       [0x8000000c ["SREP" "VER"] ["VER"]]
                       [1 ["SREP" "VER"] ["VER"]]]]
    (let [reply (respond (request/make-request {:ver [v]}))
          field (peek from)
          raw (raw-response reply)
          value (if (= 1 (count from)) (get raw field)
                    (get (tlv/decode-rt-message (get raw "SREP")) field))]
      (is (= field (result (-> reply (edited-reply from nil) (edited-reply to value))))))))
