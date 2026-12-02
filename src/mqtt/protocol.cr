require "./protocol/errors"
require "./protocol/io"
require "./protocol/packets"

module MQTT
  module Protocol
    PROTOCOL_VERSION = UInt8.static_array('M', 'Q', 'T', 'T')

    # When false (the default), `#inspect` and `#to_s` on packets mask
    # sensitive values, such as the password of a `Connect`, so they don't
    # end up in logs or exception messages. Set it to true to print them,
    # e.g. when debugging a client.
    class_property? allow_sensitive : Bool = false
  end
end
