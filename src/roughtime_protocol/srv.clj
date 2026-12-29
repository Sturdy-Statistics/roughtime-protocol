(ns roughtime-protocol.srv
  (:require
   [roughtime-protocol.compat :as compat]
   [roughtime-protocol.util :refer [bytes= sha512-bytes]]))

(set! *warn-on-reflection* true)

(defn srv-value
  "Compute SRV = SHA512(0xff || public_key)[0:32],
   using the full wire encoding of the long-term key, including any padding."
  ^bytes [^bytes longterm-pubkey]
  (let [prefix (unchecked-byte 0xff)]
    (sha512-bytes 32 prefix longterm-pubkey)))

(defn selected?
  "A single identity can answer an unaddressed request. From draft 10
  onward a supplied SRV must match the cached long-term key identifier."
  [expected {:keys [version message]}]
  (or (not (compat/supports-srv? version))
      (let [requested (get message "SRV")]
        (or (nil? requested)
            (and (bytes? requested) (= 32 (alength ^bytes requested))
                 (bytes? expected) (bytes= expected requested))))))
