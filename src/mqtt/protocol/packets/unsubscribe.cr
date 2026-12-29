module MQTT
  module Protocol
    struct Unsubscribe < Packet
      TYPE = 10u8
      getter packet_id, topic_filters, properties

      def initialize(@topic_filters : Array(String), @packet_id : UInt16,
                     @properties : UnsubscribeProperties = UnsubscribeProperties.new)
        @topic_filters.each do |filter|
          MQTT::Protocol::IO.validate_field_bytesize("topic filter", filter.bytesize)
        end
      end

      @[Deprecated("Use `#topic_filters`")]
      def topics : Array(String)
        @topic_filters
      end

      def remaining_length(version : MQTT::Protocol::Version) : UInt32
        len = 2 # packet id
        @topic_filters.each do |topic|
          # This is the length of variable header (2 bytes) plus the length of the payload.
          len += (2 + topic.bytesize)
        end
        len += version.properties_bytesize(properties)
        len.to_u32
      end

      def self.from_io(io : MQTT::Protocol::IO, flags : Flags, remaining_length : UInt32)
        decode_assert flags == 2, MQTT::Protocol::Error::InvalidFlags, flags
        decode_assert remaining_length > 2, "protocol violation"
        io.ensure_packet_budget(remaining_length)

        packet_id = io.read_packet_id
        properties = io.read_properties(UnsubscribeProperties)
        topic_filters = Array(String).new
        while io.remaining_in_packet > 0
          topic_filter = io.read_string
          Subscribe::TopicFilter.new(topic_filter, 0u8) # raises if the filter is invalid
          io.validate_shared_subscription(topic_filter)
          topic_filters << topic_filter
        end
        # The payload MUST contain at least one Topic Filter [MQTT-3.10.3-2].
        if topic_filters.empty?
          raise Error::ProtocolError.new(0x82u8, "UNSUBSCRIBE must contain at least one topic filter")
        end
        new(topic_filters, packet_id, properties)
      rescue ex : ArgumentError
        raise Error::PacketDecode.new(ex.message)
      end

      def to_io(io)
        io.validate_outbound_packet_type(TYPE)
        flags = 0b0010
        io.write_fixed_header((TYPE << 4) | flags, remaining_length(io.version))
        io.write_int(@packet_id)
        io.write_properties(properties)
        @topic_filters.each do |topic|
          io.write_string(topic)
        end
      end
    end
  end
end
