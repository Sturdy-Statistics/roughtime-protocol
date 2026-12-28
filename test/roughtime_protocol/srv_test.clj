(ns roughtime-protocol.srv-test
  (:require
   [clojure.test :refer [deftest is testing]]
   [roughtime-protocol.client :as client]
   [roughtime-protocol.merkle :as merkle]
   [roughtime-protocol.packet :as packet]
   [roughtime-protocol.request :as request]
   [roughtime-protocol.server :as server]
   [roughtime-protocol.sig :as sig]
   [roughtime-protocol.sign :as sign]
   [roughtime-protocol.srv :as srv]
   [roughtime-protocol.tlv :as tlv]
   [roughtime-protocol.util :as util]))

(set! *warn-on-reflection* true)

(defn- check-srv-value
  [b64-pub-key]
  (-> b64-pub-key
      util/b64->bytes
      srv/srv-value
      util/bytes->hex-string))

(def ^:private known-srv-values
  [{:name "cloudflare"
    :public-key-b64 "0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg="
    :srv-hex "0d93616f19641cbf68f8b41a1b659797fc9330b658a5042d6be1021194ee290c"}
   {:name "int08h"
    :public-key-b64 "AW5uAoTSTDfG5NfY1bTh08GUnOqlRb+HVhbJ3ODJvsE="
    :srv-hex "95645ff5c385c24eba48d509528a4a74e0861c0b57f46c25ee5c6a488a23246f"}
   {:name "roughtime.se"
    :public-key-b64 "S3AzfZJ5CjSdkJ21ZJGbxqdYP/SoE8fXKY0+aicsehI="
    :srv-hex "8c4bbf598f43ff13da82bfeb9e0652a4e372ab03c2cae3b6f661ea29c8ebacc2"}])

(deftest srv-test-2
  (testing "check known SRV values"
    (doseq [{:keys [name public-key-b64 srv-hex]} known-srv-values]
      (is (= srv-hex (check-srv-value public-key-b64))
          (str "failed for " name)))))

(defn- identity-fixture []
  (let [lt (sign/gen-ed25519-kp)]
    {:public (sign/public-key->raw-pub32 (.getPublic lt))
     :other (sign/public-key->raw-pub32 (.getPublic (sign/gen-ed25519-kp)))
     :certs (server/mint-new-certificate-map (.getPrivate lt))}))

(defn- with-srv [version value]
  ;; Inject the wire value directly, including lengths the client never sends.
  (let [msg (-> (request/make-request-msg {:ver [version]})
                tlv/decode-rt-message
                (assoc "SRV" value)
                tlv/encode-rt-message)]
    (if (zero? version) msg (packet/encode-packet msg))))

(defn- check-reply [public req reply index]
  (let [exchange (client/response->exchange
                  {:request-bytes req :response-bytes {:bytes reply}
                   :server-map {:public-key (util/bytes->b64 public)}})]
    (is (= index (get-in exchange [:parsed "INDX"])))
    (is (= :ok (client/validate-response exchange)))))

(def ^:private rejected-single {:replies [nil] :rejected 1 :response-failed 0})

(deftest identity-survives-online-key-renewal
  ;; Use the default JCA provider as well as the library's Bouncy Castle keys.
  (let [lt (.generateKeyPair (java.security.KeyPairGenerator/getInstance "Ed25519"))
        public (sign/public-key->raw-pub32 (.getPublic lt))
        expected (srv/srv-value public)
        req (request/make-request {:public-key public})
        issue #(server/mint-new-certificate-map (.getPrivate lt))
        original (issue)
        renewed (issue)]
    (is (not= (:online-prv!! original) (:online-prv!! renewed)))
    (doseq [certs [original renewed]]
      (is (util/bytes= expected (:srv certs)))
      (let [{[reply] :replies} (server/respond {:request-bytes req :cert-map certs})]
        (check-reply public req reply 0)))))

(deftest select-long-term-identity
  (let [{:keys [public other certs]} (identity-fixture)
        respond #(server/respond {:request-bytes % :cert-map certs})]
    (is (util/bytes= (srv/srv-value public) (:srv certs)))
    (doseq [v [1 0x8000000a 0x8000000b 0x8000000c]]
      (testing (util/long->hex v)
        (let [matching (request/make-request {:ver [v] :public-key public})
              absent (request/make-request {:ver [v]})
              unknown (request/make-request {:ver [v] :public-key other})]
          (doseq [req [matching absent]]
            (check-reply public req (first (:replies (respond req))) 0))
          (is (= rejected-single (respond unknown)))
          (is (= rejected-single (server/respond {:request-bytes matching :cert-map (dissoc certs :srv)}))
              "A supplied SRV cannot be matched without a cached identity")
          (doseq [size [0 28 36]]
            (is (= rejected-single (respond (with-srv v (byte-array size)))))))))
    (testing "earlier drafts treat SRV as an unknown extension"
      (doseq [v [0 0x80000008 0x80000009]]
        (let [req (with-srv v (byte-array 4))]
          (doseq [result [(respond req) (server/batch-respond [req] certs)]]
            (check-reply public req (first (:replies result)) 0)))))))

(deftest mixed-identity-batches
  (let [{:keys [public other certs]} (identity-fixture)]
    (doseq [v [1 0x8000000a 0x8000000b 0x8000000c]]
      (let [req #(request/make-request {:ver [v] :public-key %})
            requests [(req other) (req public) (with-srv v (byte-array 4)) (req nil) (req other)]
            {:keys [replies rejected response-failed]} (server/batch-respond requests certs)]
        (is (= [3 0] [rejected response-failed]))
        (is (= [false true false true false] (mapv bytes? replies)))
        (doseq [[index pos] [[0 1] [1 3]]]
          (check-reply public (requests pos) (replies pos) index)
          (is (= 32 (alength ^bytes (get-in (packet/decode-packet (replies pos) {:min-size-bytes 0})
                                             [:message "PATH"])))
              "Only the two accepted requests contribute leaves"))))))

(deftest rejected-requests-do-no-signing-work
  (let [{:keys [other certs]} (identity-fixture)
        wrong (request/make-request {:ver [0x80000009 0x8000000c] :public-key other})
        requests [wrong (with-srv 0x8000000b (byte-array 0)) (with-srv 0x8000000a (byte-array 36))]
        calls (atom [])
        on-error (fn [_ _] (swap! calls conj :error))
        spy (fn [label f] (fn [& args] (swap! calls conj label) (apply f args)))]
    (with-redefs [merkle/build-all (spy :tree merkle/build-all)
                  sig/sign-srep (spy :signature sig/sign-srep)
                  srv/srv-value (spy :rehash srv/srv-value)]
      (is (= rejected-single (server/respond {:request-bytes wrong :cert-map certs :on-error on-error})))
      (is (= {:replies [nil nil nil] :rejected 3 :response-failed 0}
             (server/batch-respond requests certs {:on-error on-error})))
      (is (empty? @calls)))))
