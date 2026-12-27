(ns roughtime-protocol.request
  (:require
   [roughtime-protocol.util :as util]
   [roughtime-protocol.endian :as e]
   [roughtime-protocol.tlv :as tlv]
   [roughtime-protocol.srv :as srv]
   [roughtime-protocol.compat :as compat]
   [roughtime-protocol.packet :as packet]
   [roughtime-protocol.config :as config :refer [fiducial-version]]))

(set! *warn-on-reflection* true)

(def REQUEST-TYPE
  "TYPE value for requests."
  (e/long->uint32-le 0))

(defn validate-framing!
  "Check the request header in a decoded packet, independent of server size limits."
  [{:keys [packet-len message]}]
  (let [versioned? (contains? message "VER")]
    (when (and packet-len (not versioned?))
      (throw (ex-info "Missing VER in IETF request" {})))
    (when (and (nil? packet-len) versioned?)
      (throw (ex-info "Missing ROUGHTIM header in IETF request" {})))))

(defn parse-request
  "Validate a request of at least 1024 bytes on the wire. The inclusive
  :min-size-bytes and :max-size-bytes bounds apply to the message alone."
  [^bytes request-bytes ;; packet or message (Google & IETF v0)
   & [{:keys [min-size-bytes max-size-bytes]
       :or {min-size-bytes config/min-msg-size
            max-size-bytes config/max-msg-size}}]]
  (let [{:keys [message-len message] :as decoded} (packet/decode-packet request-bytes)]
    (when (< message-len min-size-bytes)
      (throw (ex-info "Request message is smaller than the minimum size policy"
                      {:size message-len :min-size min-size-bytes})))
    (when (> message-len max-size-bytes)
      (throw (ex-info "Request message is larger than the maximum size policy"
                      {:size message-len :max-size max-size-bytes})))

    (validate-framing! decoded)
    (let [{:keys [client-vers chosen-ver]} (compat/validate-and-return-vers (get message "VER"))
          nonce (get message "NONC")]
      (compat/validate-nonce chosen-ver nonce)
      (compat/validate-type chosen-ver (get message "TYPE"))
      {:nonce nonce
       :request-bytes request-bytes
       :version chosen-ver
       :client-vers client-vers
       :message message
       :message-len message-len})))

(defn- build-request
  "Choose a single version for both the message layout and framing."
  [{:keys [ver nonce public-key msg-size]
    :or {ver      [fiducial-version]
         msg-size 1024}}]
  (let [chosen-ver (compat/choose-version ver)

        nonce-len  (compat/required-nonce-length chosen-ver)
        nonce      (or nonce
                       (util/gen-nonce {:len nonce-len}))

        _          (when-not (= nonce-len (alength ^bytes nonce))
                     (throw (ex-info "Invalid NONC length for protocol version"
                                     {:version ver
                                      :chosen-ver chosen-ver
                                      :nonce-len (alength ^bytes nonce)
                                      :required-len nonce-len})))

        pad-tag    (compat/pad-tag chosen-ver)

        ;; base message structure
        base-msg (cond-> {"NONC" nonce}

                   ;; VER tag required with 0x80000001
                   (<= 0x80000001 chosen-ver)
                   (assoc "VER" (e/u32-list->bytes ver))

                   ;; TYPE tag required with 0x8000000c
                   (<= 0x8000000c chosen-ver)
                   (assoc "TYPE" REQUEST-TYPE)

                   ;; 0x8000000a added optional SRV tag
                   (and public-key
                        (<= 0x8000000a chosen-ver))
                   (assoc "SRV" (srv/srv-value public-key)))

        ;; make a dummy message to compute padding required
        temp-msg  (tlv/encode-rt-message (assoc base-msg pad-tag (byte-array 0)))

        pad-len   (max 0 (- msg-size (alength ^bytes temp-msg)))]

    [chosen-ver (tlv/encode-rt-message (assoc base-msg pad-tag (byte-array pad-len)))]))

(defn make-request-msg
  "Construct a TLV request with version-specific nonce length and padding."
  ^bytes [opts]
  (second (build-request opts)))

(defn make-request
  "Build a RoughTime request which may be sent to a server.

   Depending on the version, this is either a full Roughtime **packet**
   (with ROUGHTIM header), or a bare RoughTime **message**.

   Accepts the options

     * ver: nil or Seq[Integer]
         Version numbers of the protocol.  Use [0] for Google.
         Defaults to `config/fiducial-version`.

     * nonce: byte[]
         Use 64 bytes for Google and IETF drafts 01–04, 32 bytes from draft 05 onward.
         Defaults to `util/gen-nonce` of the required size.

     * msg-size: integer
         Pad the message to this many bytes (default 1024). IETF packets
         add a 12-byte header. Google sends the bare message.

     * public-key: byte[]
         Long-term public key for the server.  If specified, and if the protocol
         version allows, we add a SRV tag to the request corresponding to this
         key.

   Returns request packet as a byte[]."
  ^bytes [opts]
  (let [[version msg] (build-request opts)]
    (if (zero? version)
      msg
      (packet/encode-packet msg))))
