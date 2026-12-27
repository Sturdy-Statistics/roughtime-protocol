(ns load-test.core
  (:require
   [criterium.core :as crit]

   [roughtime-protocol.sign :as sign]

   [roughtime-protocol.request :as rq]
   [roughtime-protocol.server :as server]))

(set! *warn-on-reflection* true)

(defn runme []
  (let [lt (sign/gen-ed25519-kp)
        opts {:cert-map (server/mint-new-certificate-map (.getPrivate lt))
              :request-bytes (rq/make-request {:ver [0] :msg-size 1024})}]
    (assert (bytes? (first (:replies (server/respond opts)))))
    (crit/quick-bench (server/respond opts))))

(defn- benchmark-batch [batch-size versions]
  (let [lt (sign/gen-ed25519-kp)
        public-key (sign/public-key->raw-pub32 (.getPublic lt))
        cert-map (server/mint-new-certificate-map (.getPrivate lt))
        requests (mapv #(rq/make-request {:ver [%] :msg-size 1024 :public-key public-key})
                       (take batch-size (cycle versions)))
        {:keys [replies]} (server/batch-respond requests cert-map)]
    (assert (= batch-size (count replies)))
    (assert (every? bytes? replies))
    (crit/quick-bench (server/batch-respond requests cert-map))))

(defn runme-batched []
  (benchmark-batch 128 [0x8000000c]))

(defn runme-mixed-batched []
  (benchmark-batch 1024 [0x00 0x80000008 0x8000000b 0x8000000c]))

(def ^bytes dummy-sig
  ;; 64-byte constant signature (Ed25519 signatures are 64 bytes)
  (byte-array 64 (byte 0x42)))

(defn run
  "Entry point for load testing"
  [_]

  (println "Running with BouncyCastle ED25519 signatures")
  (runme)

  (println "\n")
  (println "Running with ED25519 signatures stubbed to no-op")
  (with-redefs [sign/sign-with-context   (fn ^bytes [_ctx _content _prv] dummy-sig)
                sign/verify-with-context (fn [_ctx _content _pub _sig] true)]
    (runme))

  (println "\n")
  (println "Running batches of 128 with BouncyCastle ED25519 signatures")
  (runme-batched)

  (println "\n")
  (println "Running batches of 128 with ED25519 signatures stubbed to no-op")
  (with-redefs [sign/sign-with-context   (fn ^bytes [_ctx _content _prv] dummy-sig)
                sign/verify-with-context (fn [_ctx _content _pub _sig] true)]
    (runme-batched))


  (println "\n")
  (println "Running batches of 1024 (Mixed Versions) with BouncyCastle ED25519")
  (runme-mixed-batched)

  (println "\nRunning batches of 1024 (Mixed Versions) with ED25519 stubbed")
  (with-redefs [sign/sign-with-context   (fn ^bytes [_ctx _content _prv] dummy-sig)
                sign/verify-with-context (fn [_ctx _content _pub _sig] true)]
    (runme-mixed-batched)))
