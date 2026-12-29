require "./packets"

module MQTT
  module Protocol
    # AUTH (0x0F), new in v5. Wire-level only: the consumer decides whether to
    # honour extended authentication.
    #
    # Unlike DISCONNECT's, the tail is all or nothing (3.15.2.1): an empty AUTH
    # is Success with no properties, and anything else carries a reason code,
    # properties and an Authentication Method (3.15.2.2.2). So there is no one
    # byte form, and the shared reason-tail writer never produces one: with a
    # method required, a reason byte always comes with properties.
    struct Auth < Packet
      TYPE = 15u8

      enum ReasonCode : UInt8
        Success                = 0x00
        ContinueAuthentication = 0x18
        ReAuthenticate         = 0x19
      end

      getter reason_code, properties

      def initialize(@reason_code : ReasonCode = ReasonCode::Success,
                     @properties : AuthProperties = AuthProperties.new)
        unless empty? || @properties.authentication_method
          raise ArgumentError.new("AUTH needs an authentication method unless it is an empty Success")
        end
      end

      # The Remaining Length 0 form.
      private def empty? : Bool
        @reason_code.success? && @properties.empty?
      end

      # AUTH is v5-only, so its framing does not vary by version.
      def remaining_length(version : Version) : UInt32
        IO.tail_bytesize(@reason_code.value, @properties)
      end

      def self.from_io(io : MQTT::Protocol::IO, flags : Flags, remaining_length : UInt32)
        decode_assert flags.zero?, MQTT::Protocol::Error::InvalidFlags, flags
        io.ensure_packet_budget(remaining_length)
        if remaining_length == IO::REASON_CODE_BYTESIZE
          raise Error::ProtocolError.new(0x81u8, "AUTH reason code without property length")
        end
        reason_byte, properties = io.read_reason_tail(remaining_length, AuthProperties)
        return new if reason_byte.nil?
        reason = ReasonCode.from_value?(reason_byte) ||
                 raise Error::ProtocolError.new(0x81u8, "invalid auth reason code")
        # Also rejects the long form of an empty Success (`F0 02 00 00`): the
        # spec allows omitting the reason and properties together (3.15.2.1),
        # but once a properties section is present the method is required
        # (3.15.2.2.2).
        if properties.authentication_method.nil?
          raise Error::ProtocolError.new(0x82u8, "AUTH without authentication method")
        end
        new(reason, properties)
      end

      def to_io(io)
        # AUTH does not exist before v5; refuse to emit it rather than let the
        # v3 reason-tail writer silently drop the body.
        io.validate_outbound_packet_type(TYPE)
        io.write_reason_tail(TYPE << 4, reason_code.value, properties)
      end
    end
  end
end
