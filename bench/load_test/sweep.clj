(ns load-test.sweep
  "Offline response throughput. Each worker signs independent, complete batches."
  (:gen-class)
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [roughtime-protocol.client :as client]
            [roughtime-protocol.compat :as compat]
            [roughtime-protocol.p384 :as p384]
            [roughtime-protocol.request :as request]
            [roughtime-protocol.response-fields :as fields]
            [roughtime-protocol.server :as server]
            [roughtime-protocol.sign :as sign]
            [roughtime-protocol.util :as u])
  (:import (java.util.concurrent ExecutorService Executors Future)))

(set! *warn-on-reflection* true)

(def profiles [["google" 0] ["ietf" 0x8000000c] ["rfc" 1] ["p384" compat/p384-version]])
(def sizes [1 4 16 64 128 256 1024 4096])

(defn- setup [[protocol version]]
  (let [[raw certs]
        (if (= version compat/p384-version)
          (let [kp (p384/gen-key-pair)]
            [(p384/encode-public-key (.getPublic kp))
             (server/mint-p384-certificate-map kp)])
          (let [kp (sign/gen-ed25519-kp)]
            [(sign/public-key->raw-pub32 (.getPublic kp))
             (server/mint-new-certificate-map (.getPrivate kp))]))]
    {:protocol protocol :version version :certs certs
     :options {:ver [version] :msg-size 1024 :public-key raw}
     :pin {:version-no version :public-key (u/bytes->b64 raw)
           :public-key-type (name (compat/signing-algorithm version))}}))

(defn- prebuild [options n size]
  (when-not (zero? (mod n (* 2 size)))
    (throw (ex-info "Each worker needs a whole number of batches" {:requests n :size size})))
  (mapv (fn [_] (mapv (fn [_] (request/make-request options)) (range size)))
        (range (quot n size))))

(defn- respond [certs batches]
  ;; Keep only the last reply per worker for verification after the timer.
  (reduce (fn [_ batch]
            (let [{:keys [replies rejected response-failed]} (server/batch-respond batch certs)]
              (when-not (and (zero? rejected) (zero? response-failed)
                             (= (count replies) (count batch)) (every? bytes? replies))
                (throw (ex-info "Incomplete batch" {:size (count batch) :replies (count replies)
                                                   :rejected rejected :failed response-failed})))
              (peek replies)))
          nil batches))

(defn- verify! [pin packet reply]
  (let [exchange (client/response->exchange {:server-map pin :request-bytes packet
                                             :response-bytes {:bytes reply}})]
    (when-not (and (= (:version-no pin) (fields/version (:parsed exchange)))
                   (= :ok (client/validate-response exchange)))
      (throw (ex-info "Sample reply did not verify" {:version (:version-no pin)})))))

(defn- measure [^ExecutorService pool {:keys [certs pin]} batches workers]
  (let [width (quot (count batches) workers)
        chunks (mapv #(subvec batches % (+ % width)) (range 0 (count batches) width))
        jobs (mapv (fn [chunk] #(respond certs chunk)) chunks)
        start (System/nanoTime)
        futures (.invokeAll pool jobs)
        elapsed (- (System/nanoTime) start)
        samples (mapv #(.get ^Future %) futures)]
    (doseq [[chunk reply] (map vector chunks samples)]
      (verify! pin (peek (peek chunk)) reply))
    [elapsed (alength ^bytes (first samples))]))

(defn- progress [& args]
  (binding [*out* *err*] (apply println args)))

(defn- measure-pair [pool machine {:keys [protocol version options] :as setup} trial size requests]
  (let [start (System/nanoTime)
        batches (prebuild options requests size)
        build-ns (- (System/nanoTime) start)]
    (doseq [workers (if (odd? trial) [1 2] [2 1])]
      (let [[elapsed reply-size] (measure pool setup batches workers)
            rate (Math/round (double (/ (* 1e9 requests) elapsed)))]
        (println (str/join "," [machine protocol (format "0x%08x" version)
                                size workers trial requests build-ns elapsed rate
                                (alength ^bytes (ffirst batches)) reply-size]))
        (flush)))))

(defn run-sweep [machine {:keys [sizes requests trials warmup?]}]
  (let [cases (mapv setup profiles)
        pool (Executors/newFixedThreadPool 2)]
    (try
      (println "machine,protocol,version,batch_size,workers,trial,requests,build_ns,elapsed_ns,replies_per_second,request_bytes,reply_bytes")
      (when warmup?
        (doseq [{:keys [protocol options] :as setup} cases]
          (progress protocol "warming up")
          (doseq [size [1 256]]
            (measure pool setup (prebuild options 8192 size) 2))))
      ;; Rotate the starting protocol so none always runs on a cold machine.
      (doseq [trial (range 1 (inc trials))
              setup (take (count cases) (drop (dec trial) (cycle cases)))]
        (progress (:protocol setup) "trial" trial "of" trials)
        (doseq [size sizes]
          (measure-pair pool machine setup trial size requests)))
      (finally (.shutdownNow pool)))))

(def usage "Usage: java -jar roughtime-benchmark.jar MACHINE [--smoke]")

(defn -main [& args]
  (let [[machine flag] args]
    (cond
      (= ["--help"] args) (println usage)
      (or (not (re-matches #"[A-Za-z0-9][A-Za-z0-9._-]*" (or machine "")))
          (> (count args) 2) (and flag (not= "--smoke" flag)))
      (do (progress usage) (System/exit 2))
      :else
      (let [config (if flag
                     {:sizes sizes :requests 8192 :trials 1}
                     {:sizes sizes :requests 65536 :trials 4 :warmup? true})]
        (progress machine config)
        (when-let [info (io/resource "benchmark.edn")] (progress (slurp info)))
        (progress (System/getProperty "os.name") (System/getProperty "os.arch")
                  (System/getProperty "java.vendor") (System/getProperty "java.runtime.version")
                  "Clojure" (clojure-version) "max heap MiB"
                  (quot (.maxMemory (Runtime/getRuntime)) 1048576))
        (run-sweep machine config)
        (progress "Completed" machine)))))
