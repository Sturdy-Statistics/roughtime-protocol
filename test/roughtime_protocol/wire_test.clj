(ns roughtime-protocol.wire-test
  (:require
   [clojure.test :refer [deftest is testing]]
   [roughtime-protocol.client :as client]
   [roughtime-protocol.config :as config]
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
        cert-map (server/mint-new-certificate-map (.getPrivate lt))]
    {:request-bytes request-bytes
     :response-bytes {:bytes (server/respond {:request-bytes request-bytes :cert-map cert-map})}
     :server-map {:public-key (:b64 (sign/format-public-key (.getPublic lt)))}
     :online-key (:online-prv!! cert-map)}))

(defn- raw-response [reply]
  (:message (packet/decode-packet (get-in reply [:response-bytes :bytes]) {:min-size-bytes 0})))

(deftest signed-exchange-with-extensions
  (let [value (u/u8-ba 1 2 3 4)
        req (-> (request/make-request-msg {:ver [config/fiducial-version]})
                tlv/decode-rt-message
                (assoc "DEMO" value)
                tlv/encode-rt-message
                packet/encode-packet)
        reply (respond req)
        raw (raw-response reply)
        srep (-> (get raw "SREP") tlv/decode-rt-message
                 (assoc "EXTN" value) tlv/encode-rt-message)
        response (-> raw
                     (assoc "DEMO" value "SREP" srep "SIG" (sig/sign-srep srep (:online-key reply)))
                     tlv/encode-rt-message
                     packet/encode-packet)
        exchange (client/response->exchange (assoc-in reply [:response-bytes :bytes] response))]
    (is (= :ok (client/validate-response exchange)))
    (doseq [path [[:request "DEMO"] [:parsed "DEMO"] [:parsed "SREP" "EXTN"]]]
      (is (u/bytes= value (get-in exchange path))))
    (is (= ["01020304"] (get-in (tlv/print-rt-message-recursive (:parsed exchange))
                                ["SREP" "EXTN"])))))
