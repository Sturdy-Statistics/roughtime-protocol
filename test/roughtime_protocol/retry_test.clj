(ns roughtime-protocol.retry-test
  (:require [clojure.test :refer [deftest is testing]]
            [roughtime-protocol.client :as client]
            [roughtime-protocol.client-udp :as udp]
            [roughtime-protocol.packet :as packet]
            [roughtime-protocol.server :as server]
            [roughtime-protocol.sign :as sign]
            [roughtime-protocol.tlv :as tlv])
  (:import (clojure.lang ExceptionInfo)
           (java.net DatagramPacket DatagramSocket DatagramSocketImpl InetSocketAddress SocketTimeoutException)))

(defn- peer []
  (let [key (sign/gen-ed25519-kp)]
    {:server {:public-key (:b64 (sign/format-public-key (.getPublic key)))
              :addresses [{:protocol "udp" :address "127.0.0.1:5319"}]
              :version-no 1}
     :certs (server/mint-new-certificate-map (.getPrivate key))}))

(defn- reply [certs request]
  {:from (InetSocketAddress. "127.0.0.1" 2002)
   :bytes (first (:replies (server/respond {:request-bytes request :cert-map certs})))})

(defn- bad-signature [response]
  (let [message (:message (packet/decode-packet (:bytes response) {:min-size-bytes 0}))]
    (assoc response :bytes (-> message (assoc "SIG" (byte-array 64))
                               tlv/encode-rt-message packet/encode-packet))))

(defn- simulate
  "Each step is a function of the sent packet and the receive timeout in ms.
  Only the datagram I/O and the monotonic clock are simulated."
  [steps run]
  (let [clock (atom 0)
        sends (atom [])
        advance #(swap! clock + %)
        send (fn [_ request timeout _deadline]
               (let [step (nth steps (count @sends))
                     sent @clock]
                 (swap! sends conj {:at sent :timeout timeout :request request})
                 {:sent-ns sent :timeout-ms timeout :reply (step request timeout advance)}))]
    (binding [udp/*retry-context* {:peers (atom {}) :now-ns #(deref clock) :sleep-ns advance}]
      (with-redefs [udp/send-udp-once send]
        (run sends advance)))))

(defn- timeout [_ ms advance]
  (advance (* ms 1000000))
  nil)

(defn- error-of [f]
  (try (f) nil (catch ExceptionInfo ex ex)))

(deftest timeout-counts-toward-retry-interval
  (let [{:keys [server]} (peer)]
    (simulate (repeat timeout)
      (fn [sends _]
        (let [error (error-of #(client/make-request server))]
          (is (= "No UDP response received" (ex-message error)))
          (is (= 3 (:attempts (ex-data error))))
          (is (= [0 1000000000 2500000000] (mapv :at @sends)))
          (is (= [1000 1000 1000] (mapv :timeout @sends)))
          (is (apply = (map :request @sends)) "Resend the original packet and nonce"))))))

(deftest invalid-replies-cannot-reset-the-clock
  (let [{:keys [server certs]} (peer)
        good (fn [q _ _] (reply certs q))
        invalid (fn [q _ _] (bad-signature (reply certs q)))
        wrong-ip (fn [q _ _] (assoc (reply certs q) :from (InetSocketAddress. "127.0.0.2" 5319)))]
    (simulate [wrong-ip invalid good invalid good]
      (fn [sends _]
        (is (= 1 (get-in (client/make-request server) [:parsed "SREP" "VER"])))
        (is (= [0 1000000000 2500000000] (mapv :at @sends)))
        (is (= :ok (client/validate-response (client/make-request server))))
        (is (= [0 1000000000 2500000000 2500000000 3500000000] (mapv :at @sends))
            "Only a fully verified response resets the next failure to one second")))))

(deftest failed-calls-share-one-history-per-key
  (let [{:keys [server certs]} (peer)
        other (:server (peer))
        alias (assoc server :version-no 0x8000000c
                     :addresses [{:protocol "udp" :address "127.0.0.1:2002"}])
        invalid (fn [q _ _] (bad-signature (reply certs q)))
        good (fn [q _ _] (reply certs q))]
    (simulate [invalid invalid invalid (constantly nil) good good]
      (fn [sends advance]
        (is (= "Invalid exchange signature" (ex-message (error-of #(client/make-request server)))))
        (is (= 3 (count @sends)) "Do not sleep after exhausting the last attempt")
        (is (= 2500000000 (udp/now-ns)))
        (advance 250000000)
        (is (some? (error-of #(client/make-request other :retries 0))))
        (is (= :ok (client/validate-response (client/make-request alias))))
        (is (= :ok (client/validate-response (client/make-request server))))
        (is (= [0 1000000000 2500000000 2750000000 4750000000 4750000000]
               (mapv :at @sends)))))))

(deftest fractional-intervals-and-24-hour-cap
  (let [{:keys [server]} (peer)]
    (simulate (repeat (constantly nil))
      (fn [sends _]
        (dotimes [_ 32] (error-of #(client/make-request server :retries 0)))
        (let [intervals (mapv (fn [[a b]] (- (:at b) (:at a))) (partition 2 1 @sends))]
          (is (= 31 (count intervals)))
          (is (= [1000000000 1500000000 2250000000 3375000000] (take 4 intervals)))
          (is (= 85222692992393 (nth intervals 28)))
          (is (= [86400000000000 86400000000000] (take-last 2 intervals))))))))

(deftest total-budget-includes-sleep-and-earlier-attempts
  (let [{:keys [server certs]} (peer)
        late (fn [q ms advance]
               (advance (* (inc ms) 1000000))
               (reply certs q))]
    (simulate [timeout timeout late]
      (fn [sends _]
        (let [exchange (client/make-request server :max-elapsed-ns 3000000000)]
          (is (= :ok (client/validate-response exchange)))
          (is (= [1000 1000 500] (mapv :timeout @sends)))
          (is (= 3001000000 (:elapsed-ns exchange)) "Keep late replies for chain diagnostics"))))
    (simulate (repeat (constantly nil))
      (fn [sends _]
        (is (some? (error-of #(client/make-request server :max-elapsed-ns 1000000000))))
        (is (= 1 (count @sends)) "No send when the next eligible time is at the deadline")
        (is (= 0 (udp/now-ns)))
        (let [error (error-of #(client/make-request server :max-elapsed-ns 500000000))]
          (is (= 0 (:attempts (ex-data error))))
          (is (= 1 (count @sends)) "An existing cooldown can consume the entire budget"))))))

(deftest pause-between-waiting-and-sending
  (let [{:keys [server]} (peer)]
    (doseq [[pause expected-ms] [[300000000 200] [499999999 1]
                                 [500000000 nil] [500000001 nil]]]
      (testing (str "Pause of " pause " ns with 500 ms left")
        (let [peers (atom {})
              clock (atom 0)
              sends (atom [])]
          ;; Read zero in await-turn, then resume after the pause.
          (binding [udp/*retry-context* {:peers peers :now-ns #(first (reset-vals! clock pause))}]
            (with-redefs [udp/send-udp-once (fn [_ _ ms _]
                                              (swap! sends conj ms)
                                              {:sent-ns @clock :timeout-ms ms :reply nil})]
              (let [error (error-of #(udp/send-udp server (byte-array 1)
                                                   {:deadline-ns 500000000 :retries 0}))]
                (is (= (if expected-ms [expected-ms] []) @sends))
                (is (= (count @sends) (:attempts (ex-data error))))
                (when-not expected-ms
                  (is (empty? @peers) "A skipped send must not start a cooldown"))))))))))

(deftest skipped-retry-preserves-the-first-failure
  (let [{:keys [server]} (peer)
        failure (ex-info "First attempt failed" {})
        clock (atom 0)
        peers (atom {})
        sends (atom 0)]
    ;; The retry is eligible at 1 s, then the thread pauses until the deadline.
    (binding [udp/*retry-context* {:peers peers :sleep-ns #(swap! clock + %)
                                  :now-ns #(if (= 1000000000 @clock)
                                             (first (reset-vals! clock 1500000000))
                                             @clock)}]
      (with-redefs [udp/send-udp-once (fn [_ _ _ _]
                                        (swap! sends inc)
                                        {:sent-ns @clock :error failure})]
        (let [error (error-of #(udp/send-udp server (byte-array 1) {:deadline-ns 1500000000}))]
          (is (identical? failure error)))
        (is (= 1 @sends))
        (is (= {:sent-ns 0 :failures 1} (get @peers (:public-key server))))))))

(defn- test-socket [setup! send! receive!]
  ;; An inert implementation lets us pause at the socket calls without binding a port.
  (let [timeout-ms (atom nil)]
    (proxy [DatagramSocket] [(proxy [DatagramSocketImpl] [] (close []))]
      (setReceiveBufferSize [_] (setup!))
      (send [_] (send!))
      (setSoTimeout [ms] (reset! timeout-ms ms))
      (receive [packet] (receive! packet @timeout-ms)))))

(deftest socket-setup-and-send-use-the-exchange-budget
  (let [{:keys [server]} (peer)]
    (doseq [[deadline setup send-time expected]
            [[500000000 500000000 0 []]
             [500000000 100000000 200000000 [[:send 100000000] [:receive 200]]]
             [500000000 100000000 399999999 [[:send 100000000] [:receive 1]]]
             [500000000 100000000 400000000 [[:send 100000000]]]
             [nil 100000000 400000000 [[:send 100000000] [:receive 1000]]]]]
      (let [clock (atom 0)
            peers (atom {})
            events (atom [])
            socket (test-socket #(swap! clock + setup)
                                #(do (swap! events conj [:send @clock]) (swap! clock + send-time))
                                (fn [_ ms]
                                  (swap! events conj [:receive ms])
                                  (throw (SocketTimeoutException.))))]
        (binding [udp/*retry-context* {:peers peers :now-ns #(deref clock)}]
          (with-redefs [udp/open-socket (constantly socket)]
            (let [error (error-of #(udp/send-udp server (byte-array 1)
                                                 {:deadline-ns deadline :retries 0}))]
              (is (= expected @events))
              (is (= (get-in expected [1 1]) (:timeout-ms (ex-data error))))
              (is (= (if (seq expected) 1 0) (:attempts (ex-data error))))
              (is (= (when (seq expected) {:sent-ns setup :failures 1})
                     (get @peers (:public-key server)))))))))))

(deftest failed-send-starts-backoff-after-setup
  (let [{:keys [server]} (peer)
        clock (atom 0)
        sends (atom [])
        failure (java.io.IOException. "Failed send")
        open (fn []
               (test-socket #(when (empty? @sends) (swap! clock + 100000000))
                            #(do (swap! sends conj @clock) (throw failure))
                            (fn [_ _] (is false "No receive after a failed send"))))]
    (binding [udp/*retry-context* {:peers (atom {}) :now-ns #(deref clock)
                                  :sleep-ns #(swap! clock + %)}]
      (with-redefs [udp/open-socket open]
        (try
          (udp/send-udp server (byte-array 1) {:retries 1})
          (is false "Expected the send error")
          (catch java.io.IOException ex (is (identical? failure ex))))
        (is (= [100000000 1100000000] @sends))))))

(deftest zero-timeout-cannot-disable-the-deadline
  (let [addr (InetSocketAddress. "127.0.0.1" 5319)
        sends (atom 0)]
    (binding [udp/*retry-context* {:now-ns (constantly 0)}]
      (with-redefs [udp/open-socket #(test-socket (constantly nil) (fn [] (swap! sends inc))
                                                   (fn [_ _] (throw (SocketTimeoutException.))))]
        (is (thrown? ExceptionInfo (udp/send-udp-once addr (byte-array 1) 0 500000000)))
        (is (zero? @sends))))))

(deftest raw-udp-call-preserves-its-contract
  (let [addr (InetSocketAddress. "127.0.0.1" 5319)
        call (fn [receive!]
               (with-redefs [udp/open-socket #(test-socket (constantly nil) (constantly nil) receive!)]
                 (udp/send-udp-once addr (byte-array 1) 100)))
        reply (call (fn [^DatagramPacket packet ms]
                      (is (= 100 ms))
                      (.setSocketAddress packet addr)
                      (System/arraycopy (byte-array [1 2 3]) 0 (.getData packet) 0 3)
                      (.setLength packet 3)))]
    (is (= addr (:from reply)))
    (is (= [1 2 3] (vec (:bytes reply))))
    (is (nil? (call (fn [_ _] (throw (SocketTimeoutException.))))))
    (is (thrown-with-msg? java.io.IOException #"Failed receive"
                          (call (fn [_ _] (throw (java.io.IOException. "Failed receive"))))))))

(deftest malformed-and-unrelated-signed-replies
  (let [{:keys [server certs]} (peer)
        unrelated (client/build-request-packet server (byte-array 32))
        truncated {:bytes (byte-array 4) :from (InetSocketAddress. "127.0.0.1" 5319)}]
    (simulate [(constantly truncated)
               (constantly (reply certs unrelated))
               (fn [q _ _] (reply certs q))]
      (fn [sends _]
        (let [exchange (client/make-request server :nonce (byte-array 32 (byte 1)))]
          (is (= :ok (client/validate-response exchange)))
          (is (= [0 1000000000 2500000000] (mapv :at @sends)))
          (is (empty? @(:peers udp/*retry-context*))))))))

(deftest raw-reply-cannot-clear-existing-backoff
  (let [{:keys [server certs]} (peer)
        raw #(udp/send-udp server (byte-array 1) {:retries 0})]
    (simulate [(constantly nil)
               (constantly {:from (InetSocketAddress. "127.0.0.1" 2002) :bytes (byte-array 1)})
               (fn [q _ _] (reply certs q))]
      (fn [sends _]
        (is (thrown? ExceptionInfo (raw)))
        (is (bytes? (:bytes (raw))))
        (is (= :ok (client/validate-response (client/make-request server))))
        (is (= [0 1000000000 2000000000] (mapv :at @sends)))))))

(deftest concurrent-queries-cannot-bypass-a-failure
  (let [{:keys [server certs]} (peer)
        other (:server (peer))
        entered (promise)
        release (promise)
        slow (fn [_ _ _] (deliver entered true) (deref release 5000 nil) nil)]
    (simulate [slow (constantly nil) (fn [q _ _] (reply certs q))]
      (fn [sends _]
        (let [first-query (future (error-of #(client/make-request server :retries 0)))]
          (try
            (is (true? (deref entered 5000 nil)))
            (is (some? (error-of #(client/make-request other :retries 0)))
                "Other keys at this address are independent")
            (let [second-query (future (client/make-request server))]
              (deliver release true)
              (is (instance? ExceptionInfo (deref first-query 5000 nil)))
              (is (= :ok (client/validate-response (deref second-query 5000 nil))))
              (is (= [0 0 1000000000] (mapv :at @sends))))
            (finally (deliver release true))))))))
