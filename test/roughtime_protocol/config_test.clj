(ns roughtime-protocol.config-test
  (:require [clojure.test :refer [deftest is]]
            [roughtime-protocol.config :as config]))

(deftest cloudflare-google-only
  (is (not (contains? config/ecosystem "Cloudflare")))
  (let [server (config/ecosystem "Cloudflare-goog")]
    (is (= 0 (:version-no server)))
    (is (= 1024 (:msg-size server)))
    (is (= "0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=" (:public-key server)))
    (is (= [{:protocol "udp" :address "roughtime.cloudflare.com:2003"}]
           (:addresses server)))))
