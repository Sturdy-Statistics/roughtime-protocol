(ns roughtime-protocol.batched-request-test
  (:require
   [clojure.test :refer [deftest is testing]]
   [roughtime-protocol.config :as config]
   [roughtime-protocol.sig :as sig]
   [roughtime-protocol.srep :as srep]
   [roughtime-protocol.util :as u]
   [roughtime-protocol.sign :as sign]
   [roughtime-protocol.request :as rq]
   [roughtime-protocol.client :as client]
   [roughtime-protocol.server :as server]))

(set! *warn-on-reflection* true)

(defn- check-batch-roundtrip [versions]
  (let [lt (sign/gen-ed25519-kp)
        public (sign/public-key->raw-pub32 (.getPublic lt))
        certs (server/mint-new-certificate-map (.getPrivate lt))
        requests (mapv #(rq/make-request {:ver [%] :msg-size 1024 :public-key public}) versions)
        {:keys [replies rejected response-failed]}
        (server/batch-respond requests certs {:min-size-bytes 1024})]
    (is (= [0 0] [rejected response-failed]))
    (is (= (count requests) (count replies)))
    ;; A shuffled reply would fail nonce or Merkle proof verification.
    (doseq [i (range (count requests))]
      (let [exchange (client/response->exchange
                      {:request-bytes (requests i)
                       :response-bytes {:bytes (replies i)}
                       :server-map {:public-key (u/bytes->b64 public)}})]
        (is (= :ok (client/validate-response exchange))
            (str "Validation failed for request at index " i))))))

(deftest batched-response-roundtrip
  (doseq [v [0x00 1 0x80000008 0x8000000b 0x8000000c]]
    (testing (u/long->hex v)
      (check-batch-roundtrip (repeat 100 v)))))

(deftest multi-version-batch-test
  (let [versions [0x00 1 0x80000003 0x80000004 0x80000006 0x80000008
                  0x80000009 0x8000000a 0x8000000b 0x8000000c]]
    (check-batch-roundtrip (take 128 (cycle versions)))))

(deftest typed-replies-fit-minimum-udp-requests
  (let [lt (sign/gen-ed25519-kp)
        pub (u/bytes->b64 (sign/public-key->raw-pub32 (.getPublic lt)))
        certs (server/mint-new-certificate-map (.getPrivate lt))]
    (doseq [v [1 0x8000000c]
            [n depth] [[1 0] [256 8] [1024 10]]]
      (testing (str "version " (u/long->hex v) ", batch of " n)
        (let [requests (vec (repeatedly n #(rq/make-request {:ver [v] :msg-size 1012})))
              {:keys [replies rejected response-failed]} (server/batch-respond requests certs)
              last-reply (client/response->exchange
                          {:request-bytes (peek requests)
                           :response-bytes {:bytes (peek replies)}
                           :server-map {:public-key pub}})]
          (is (= [n 0 0] [(count replies) rejected response-failed]))
          (is (every? #(= 1024 (alength ^bytes %)) requests))
          (is (every? #(<= (alength ^bytes %) 1024) replies))
          (is (= :ok (client/validate-response last-reply)))
          (is (= (dec n) (get-in last-reply [:parsed "INDX"])))
          (is (= (* depth 32) (alength ^bytes (get-in last-reply [:parsed "PATH"]))))
          (is (= (if (= v 1) (remove zero? config/supported-versions) config/supported-versions)
                 (get-in last-reply [:parsed "SREP" "VERS"]))))))))

(deftest single-request-only-drafts
  (let [lt (sign/gen-ed25519-kp)
        certs (server/mint-new-certificate-map (.getPrivate lt))
        pub (u/bytes->b64 (sign/public-key->raw-pub32 (.getPublic lt)))
        build-srep srep/srep-bytes
        sign-srep sig/sign-srep
        v1 0x80000001
        v2 0x80000002
        v3 0x80000003
        v8 0x80000008]
    (testing "An explicit batch skips single-request drafts even with just one input"
      (doseq [version [v1 v2]]
        (let [req (rq/make-request {:ver [version]})]
          (is (= {:replies [nil] :rejected 1 :response-failed 0}
                 (server/batch-respond [req] certs))))))
    (testing "Only the negotiated version matters, even with several offers"
      (let [requests [(rq/make-request {:ver [v1 v2]})
                      (rq/make-request {:ver [v1 v2 v3]})]]
        (is (= {:replies [false true] :rejected 1 :response-failed 0}
               (update (server/batch-respond requests certs) :replies #(mapv bytes? %))))))
    (doseq [[versions expected] [[[v1 v8 v2 v8] [nil v8 nil v8]]
                                 [[v2 0 v1 v3 v2 0] [nil 0 nil v3 nil 0]]
                                 [[1 0x8000000c v1 1 v2 0x8000000c]
                                  [1 0x8000000c nil 1 nil 0x8000000c]]
                                 [[v1 v2 v1 v2] [nil nil nil nil]]]]
      (testing (str "Negotiated versions " (mapv u/long->hex versions))
        (let [requests (mapv #(rq/make-request {:ver [%]}) versions)
              groups (atom [])
              signatures (atom 0)
              {:keys [replies rejected response-failed]}
              (with-redefs [srep/srep-bytes (fn [root opts]
                                              (swap! groups conj (:version opts))
                                              (build-srep root opts))
                            sig/sign-srep (fn [srep key opts]
                                            (swap! signatures inc)
                                            (sign-srep srep key opts))]
                (server/batch-respond requests certs))
              served (set (remove nil? expected))]
          (is (= (count (filter nil? expected)) rejected))
          (is (zero? response-failed))
          (is (= served (set @groups)) "Only batchable versions produce SREP")
          (is (= (count served) @signatures) "One signature per served version")
          (is (= (count requests) (count replies)))
          (doseq [[i version] (map-indexed vector expected)]
            (if version
              (let [exchange (client/response->exchange
                              {:request-bytes (requests i)
                               :response-bytes {:bytes (replies i)}
                               :server-map {:public-key pub}})]
                (is (= :ok (client/validate-response exchange)))
                (is (= version (:response-version (client/process-time exchange))))
                (is (<= (alength ^bytes (replies i)) (alength ^bytes (requests i))))
                (when (#{1 0x8000000c} version)
                  (is (= (count (filter #{version} (take i versions)))
                         (get-in exchange [:parsed "INDX"])))
                  (is (= 32 (alength ^bytes (get-in exchange [:parsed "PATH"]))))))
              (is (nil? (replies i))))))))))

(deftest signing-failure-isolated-from-policy-drops
  (let [lt (sign/gen-ed25519-kp)
        certs (server/mint-new-certificate-map (.getPrivate lt))
        requests (mapv #(rq/make-request {:ver [%]}) [0x80000001 0x80000008 0x80000002 0])
        errors (atom [])
        ;; Missing the draft-08 certificate is a server error. Google still works.
        {:keys [replies rejected response-failed]}
        (server/batch-respond requests (dissoc certs 0x80000008)
                              {:on-error (fn [v ex] (swap! errors conj [v ex]))})]
    (is (= [2 1] [rejected response-failed]))
    (is (= [false false false true] (mapv bytes? replies)))
    (is (= [0x80000008] (mapv first @errors)))
    (is (instance? Exception (second (first @errors))))))

(deftest batch-respond-error-handling-test
  (let [lt!!       (sign/gen-ed25519-kp)
        lt-prv!!   (.getPrivate lt!!)
        cert-map   (server/mint-new-certificate-map lt-prv!!)
        public-key (-> (.getPublic lt!!) sign/public-key->raw-pub32)

        valid-req  (rq/make-request {:ver [0x00] :msg-size 1024 :public-key public-key})
        v1-req     (rq/make-request {:ver [0x80000001] :msg-size 1024 :public-key public-key})
        v2-req     (rq/make-request {:ver [0x80000002] :msg-size 1024 :public-key public-key})
        junk-req   (byte-array [0xDE 0xAD 0xBE 0xEF])]

    (testing "Malformed and unsupported requests result in nil responses within a batch"
      (let [request-batch [valid-req   ;; 0: Valid
                           junk-req    ;; 1: Parse Error
                           v1-req      ;; 2: Single-request only
                           valid-req   ;; 3: Valid
                           v2-req      ;; 4: Single-request only
                           junk-req]   ;; 5: Parse Error

            result (server/batch-respond request-batch cert-map)]
        (is (= {:replies [true false false true false false] :rejected 4 :response-failed 0}
               (update result :replies #(mapv bytes? %))))))

    (testing "A batch of entirely junk requests"
      (let [junk-batch [junk-req nil junk-req (byte-array 0) junk-req]
            result (server/batch-respond junk-batch cert-map)]
        (is (= {:replies [nil nil nil nil nil] :rejected 5 :response-failed 0} result))))))
