(ns roughtime-protocol.client-udp-test
  (:require [clojure.test :refer [deftest is testing]]
            [roughtime-protocol.client-udp :as udp])
  (:import (clojure.lang ExceptionInfo)
           (java.net InetSocketAddress)))

(defn- endpoint [address]
  {:protocol "udp" :address address})

(deftest verify-source-address-only
  (let [server {:addresses [(endpoint "127.0.0.1:2002")]}
        receive (fn [from opts]
                  (binding [udp/*retry-context* (assoc udp/*retry-context* :peers (atom {}))]
                    (with-redefs [udp/send-udp-once (fn [_ _ _ _]
                                                      {:sent-ns 0 :reply {:from from :bytes (byte-array 1)}})]
                      (:from (udp/send-udp server (byte-array 1) (assoc opts :retries 0))))))
        other-port (InetSocketAddress. "127.0.0.1" 5319)
        other-ip (InetSocketAddress. "127.0.0.2" 2002)]
    (is (= other-port (receive other-port {})))
    (is (thrown-with-msg? ExceptionInfo #"No UDP response" (receive other-ip {})))
    (is (= other-ip (receive other-ip {:verify-src? false})))))

(deftest resolve-the-first-udp-endpoint
  ;; Exercise the real selection and parsing without doing DNS or opening a socket.
  (with-redefs [udp/resolve-host (fn [host ^long port]
                                   (InetSocketAddress/createUnresolved host (int port)))]
    (doseq [[address host port] [["localhost:1" "localhost" 1]
                                 ["time.example:65535" "time.example" 65535]
                                 ["127.0.0.1:2002" "127.0.0.1" 2002]
                                 ["[::1]:2002" "::1" 2002]
                                 ["[2001:db8::1]:1234" "2001:db8::1" 1234]]]
      (testing address
        (let [server {:addresses [{:protocol "tcp" :address "ignored:1"}
                                  (endpoint address) (endpoint "ignored:2")]}
              resolved (#'udp/resolve-server server)]
          (is (= [host port] [(.getHostString resolved) (.getPort resolved)])))))))

(deftest reject-invalid-endpoints-before-resolution
  (let [lookups (atom 0)]
    (with-redefs [udp/resolve-host (fn [_ ^long _port] (swap! lookups inc) nil)]
      (doseq [address [nil "" "localhost" ":2002" "localhost:" "localhost:0"
                       "host:-1" "host:65536" "host:abc" "host:12:34" "127.0.0.999:1"
                       "[::1:2002" "2001:1234::1:2002" "[host]:123" "[::1]:42/"
                       "user@host:123" "udp://host:123" "host:123?x" "host:123#f"]]
        (testing (pr-str address)
          (is (thrown-with-msg? ExceptionInfo #"Invalid UDP address"
                                (#'udp/resolve-server {:addresses [(endpoint address)]})))))
      (doseq [addresses [nil [] [{:protocol "tcp" :address "host:2002"}]]]
        (is (thrown-with-msg? ExceptionInfo #"No UDP address"
                              (#'udp/resolve-server {:addresses addresses}))))
      (is (zero? @lookups)))))
