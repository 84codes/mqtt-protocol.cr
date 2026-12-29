require "./properties/base"

module MQTT
  module Protocol
    # The property sections of MQTT 5.0, one struct per packet type: a property
    # that is illegal in a packet is absent from its struct, so it cannot be
    # constructed or decoded there. See `Properties` for what they share.

    struct ConnectProperties
      include Properties

      # A v3 CONNECT gets its value from Clean Session instead, see `Connect`.
      field session_expiry_interval : UInt32?, default: 0u32
      # 3.1.2.11.3
      field receive_maximum : UInt16?, default: 65535u16, range: (1..65535)
      # 3.1.2.11.4. Absent means no limit beyond the protocol's own.
      field maximum_packet_size : UInt32?, range: (1..UInt32::MAX)
      field topic_alias_maximum : UInt16?, default: 0u16
      field request_response_information : Bool?, default: false
      field request_problem_information : Bool?, default: true
      field authentication_method : String?
      field authentication_data : Bytes?

      def initialize(*, @session_expiry_interval : UInt32? = nil,
                     receive_maximum : UInt16? = nil,
                     maximum_packet_size : UInt32? = nil,
                     @topic_alias_maximum : UInt16? = nil,
                     @request_response_information : Bool? = nil,
                     @request_problem_information : Bool? = nil,
                     authentication_method : String? = nil,
                     authentication_data : Bytes? = nil,
                     user_properties : Array(StringPair)? = nil)
        self.receive_maximum = receive_maximum
        self.maximum_packet_size = maximum_packet_size
        self.authentication_method = authentication_method
        self.authentication_data = authentication_data
        self.user_properties = user_properties
      end

      protected def encode(io : IO?) : Int32
        write(io, 0x11u8, @session_expiry_interval) +
          write(io, 0x21u8, @receive_maximum) +
          write(io, 0x27u8, @maximum_packet_size) +
          write(io, 0x22u8, @topic_alias_maximum) +
          write(io, 0x19u8, @request_response_information) +
          write(io, 0x17u8, @request_problem_information) +
          write(io, 0x15u8, @authentication_method) +
          write(io, 0x16u8, @authentication_data) +
          write(io, 0x26u8, @user_properties)
      end

      protected def decode(io : IO, id : UInt8) : Bool
        case id
        when 0x11u8
          self.session_expiry_interval = once(id, @session_expiry_interval) { io.read_four_byte_int }
        when 0x21u8
          self.receive_maximum = once(id, @receive_maximum) { io.read_int }
        when 0x27u8
          self.maximum_packet_size = once(id, @maximum_packet_size) { io.read_four_byte_int }
        when 0x22u8
          self.topic_alias_maximum = once(id, @topic_alias_maximum) { io.read_int }
        when 0x19u8
          self.request_response_information = once(id, @request_response_information) { read_bool(io, id) }
        when 0x17u8
          self.request_problem_information = once(id, @request_problem_information) { read_bool(io, id) }
        when 0x15u8
          self.authentication_method = once(id, @authentication_method) { io.read_string }
        when 0x16u8
          self.authentication_data = once(id, @authentication_data) { io.read_bytes }
        else
          return false
        end
        true
      end
    end

    struct WillProperties
      include Properties

      field will_delay_interval : UInt32?, default: 0u32
      field payload_format_indicator : Bool?, default: false
      # Absent means the message does not expire.
      field message_expiry_interval : UInt32?
      field content_type : String?
      field response_topic : String?
      field correlation_data : Bytes?

      def initialize(*, @will_delay_interval : UInt32? = nil,
                     @payload_format_indicator : Bool? = nil,
                     @message_expiry_interval : UInt32? = nil,
                     content_type : String? = nil,
                     response_topic : String? = nil,
                     correlation_data : Bytes? = nil,
                     user_properties : Array(StringPair)? = nil)
        self.content_type = content_type
        self.response_topic = response_topic
        self.correlation_data = correlation_data
        self.user_properties = user_properties
      end

      def response_topic=(value : String?)
        validate_response_topic(value)
        previous_def
      end

      protected def encode(io : IO?) : Int32
        write(io, 0x18u8, @will_delay_interval) +
          write(io, 0x01u8, @payload_format_indicator) +
          write(io, 0x02u8, @message_expiry_interval) +
          write(io, 0x03u8, @content_type) +
          write(io, 0x08u8, @response_topic) +
          write(io, 0x09u8, @correlation_data) +
          write(io, 0x26u8, @user_properties)
      end

      protected def decode(io : IO, id : UInt8) : Bool
        case id
        when 0x18u8
          self.will_delay_interval = once(id, @will_delay_interval) { io.read_four_byte_int }
        when 0x01u8
          self.payload_format_indicator = once(id, @payload_format_indicator) { read_bool(io, id) }
        when 0x02u8
          self.message_expiry_interval = once(id, @message_expiry_interval) { io.read_four_byte_int }
        when 0x03u8
          self.content_type = once(id, @content_type) { io.read_string }
        when 0x08u8
          self.response_topic = once(id, @response_topic) { io.read_string }
        when 0x09u8
          self.correlation_data = once(id, @correlation_data) { io.read_bytes }
        else
          return false
        end
        true
      end
    end

    struct ConnackProperties
      include Properties

      # 3.2.2.3.2: absent means the value from CONNECT stands, which this struct
      # cannot know, so no default.
      field session_expiry_interval : UInt32?
      # 3.2.2.3.3
      field receive_maximum : UInt16?, default: 65535u16, range: (1..65535)
      # 3.2.2.3.4: only 0 or 1 may be sent; absent means 2.
      field maximum_qos : UInt8?, default: 2u8, range: (0..1)
      field retain_available : Bool?, default: true
      # 3.2.2.3.6. Absent means no limit beyond the protocol's own.
      field maximum_packet_size : UInt32?, range: (1..UInt32::MAX)
      field assigned_client_identifier : String?
      field topic_alias_maximum : UInt16?, default: 0u16
      field reason_string : String?
      field wildcard_subscription_available : Bool?, default: true
      field subscription_identifier_available : Bool?, default: true
      field shared_subscription_available : Bool?, default: true
      # 3.2.2.3.14: absent means the Keep Alive from CONNECT stands.
      field server_keep_alive : UInt16?
      field response_information : String?
      field server_reference : String?
      field authentication_method : String?
      field authentication_data : Bytes?

      def initialize(*, @session_expiry_interval : UInt32? = nil,
                     receive_maximum : UInt16? = nil,
                     maximum_qos : UInt8? = nil,
                     @retain_available : Bool? = nil,
                     maximum_packet_size : UInt32? = nil,
                     assigned_client_identifier : String? = nil,
                     @topic_alias_maximum : UInt16? = nil,
                     reason_string : String? = nil,
                     @wildcard_subscription_available : Bool? = nil,
                     @subscription_identifier_available : Bool? = nil,
                     @shared_subscription_available : Bool? = nil,
                     @server_keep_alive : UInt16? = nil,
                     response_information : String? = nil,
                     server_reference : String? = nil,
                     authentication_method : String? = nil,
                     authentication_data : Bytes? = nil,
                     user_properties : Array(StringPair)? = nil)
        self.receive_maximum = receive_maximum
        self.maximum_qos = maximum_qos
        self.maximum_packet_size = maximum_packet_size
        self.assigned_client_identifier = assigned_client_identifier
        self.reason_string = reason_string
        self.response_information = response_information
        self.server_reference = server_reference
        self.authentication_method = authentication_method
        self.authentication_data = authentication_data
        self.user_properties = user_properties
      end

      # Absent means available in v5, but subscription identifiers and shared
      # subscriptions do not exist in v3, so a v3 server offers neither.
      def self.v3_equivalent : self
        new(subscription_identifier_available: false, shared_subscription_available: false)
      end

      protected def encode(io : IO?) : Int32
        write(io, 0x11u8, @session_expiry_interval) +
          write(io, 0x21u8, @receive_maximum) +
          write(io, 0x24u8, @maximum_qos) +
          write(io, 0x25u8, @retain_available) +
          write(io, 0x27u8, @maximum_packet_size) +
          write(io, 0x12u8, @assigned_client_identifier) +
          write(io, 0x22u8, @topic_alias_maximum) +
          write(io, 0x1Fu8, @reason_string) +
          write(io, 0x28u8, @wildcard_subscription_available) +
          write(io, 0x29u8, @subscription_identifier_available) +
          write(io, 0x2Au8, @shared_subscription_available) +
          write(io, 0x13u8, @server_keep_alive) +
          write(io, 0x1Au8, @response_information) +
          write(io, 0x1Cu8, @server_reference) +
          write(io, 0x15u8, @authentication_method) +
          write(io, 0x16u8, @authentication_data) +
          write(io, 0x26u8, @user_properties)
      end

      # ameba:disable Metrics/CyclomaticComplexity
      protected def decode(io : IO, id : UInt8) : Bool
        case id
        when 0x11u8
          self.session_expiry_interval = once(id, @session_expiry_interval) { io.read_four_byte_int }
        when 0x21u8
          self.receive_maximum = once(id, @receive_maximum) { io.read_int }
        when 0x24u8
          self.maximum_qos = once(id, @maximum_qos) { io.read_byte }
        when 0x25u8
          self.retain_available = once(id, @retain_available) { read_bool(io, id) }
        when 0x27u8
          self.maximum_packet_size = once(id, @maximum_packet_size) { io.read_four_byte_int }
        when 0x12u8
          self.assigned_client_identifier = once(id, @assigned_client_identifier) { io.read_string }
        when 0x22u8
          self.topic_alias_maximum = once(id, @topic_alias_maximum) { io.read_int }
        when 0x1Fu8
          self.reason_string = once(id, @reason_string) { io.read_string }
        when 0x28u8
          self.wildcard_subscription_available = once(id, @wildcard_subscription_available) { read_bool(io, id) }
        when 0x29u8
          self.subscription_identifier_available = once(id, @subscription_identifier_available) { read_bool(io, id) }
        when 0x2Au8
          self.shared_subscription_available = once(id, @shared_subscription_available) { read_bool(io, id) }
        when 0x13u8
          self.server_keep_alive = once(id, @server_keep_alive) { io.read_int }
        when 0x1Au8
          self.response_information = once(id, @response_information) { io.read_string }
        when 0x1Cu8
          self.server_reference = once(id, @server_reference) { io.read_string }
        when 0x15u8
          self.authentication_method = once(id, @authentication_method) { io.read_string }
        when 0x16u8
          self.authentication_data = once(id, @authentication_data) { io.read_bytes }
        else
          return false
        end
        true
      end
    end

    struct PublishProperties
      include Properties

      field payload_format_indicator : Bool?, default: false
      # Absent means the message does not expire.
      field message_expiry_interval : UInt32?
      field topic_alias : UInt16?, range: (1..65535)
      field response_topic : String?
      field correlation_data : Bytes?
      field content_type : String?
      @subscription_identifiers : Array(UInt32)?

      def initialize(*, @payload_format_indicator : Bool? = nil,
                     @message_expiry_interval : UInt32? = nil,
                     topic_alias : UInt16? = nil,
                     response_topic : String? = nil,
                     correlation_data : Bytes? = nil,
                     content_type : String? = nil,
                     user_properties : Array(StringPair)? = nil,
                     subscription_identifiers : Array(UInt32)? = nil)
        self.topic_alias = topic_alias
        self.response_topic = response_topic
        self.correlation_data = correlation_data
        self.content_type = content_type
        self.user_properties = user_properties
        self.subscription_identifiers = subscription_identifiers
      end

      def response_topic=(value : String?)
        validate_response_topic(value)
        previous_def
      end

      # 3.3.2.3.8: repeatable, as a message can match several subscriptions.
      # Allocates when absent, see `#user_properties`.
      def subscription_identifiers : Array(UInt32)
        @subscription_identifiers || [] of UInt32
      end

      def subscription_identifiers? : Array(UInt32)?
        @subscription_identifiers
      end

      def subscription_identifiers=(value : Array(UInt32)?)
        value.try &.each { |id| validate_subscription_identifier(id) }
        @subscription_identifiers = value.try { |list| list unless list.empty? }
      end

      private def validate_subscription_identifier(id : UInt32) : Nil
        return if id.in?(1..MAX_PAYLOAD_SIZE)
        raise ArgumentError.new("subscription_identifiers must be in 1..#{MAX_PAYLOAD_SIZE}, got #{id}")
      end

      protected def encode(io : IO?) : Int32
        write(io, 0x01u8, @payload_format_indicator) +
          write(io, 0x02u8, @message_expiry_interval) +
          write(io, 0x23u8, @topic_alias) +
          write(io, 0x08u8, @response_topic) +
          write(io, 0x09u8, @correlation_data) +
          write(io, 0x03u8, @content_type) +
          write(io, 0x26u8, @user_properties) +
          (@subscription_identifiers.try &.sum { |id| write_subscription_identifier(io, id) } || 0)
      end

      protected def decode(io : IO, id : UInt8) : Bool
        case id
        when 0x01u8
          self.payload_format_indicator = once(id, @payload_format_indicator) { read_bool(io, id) }
        when 0x02u8
          self.message_expiry_interval = once(id, @message_expiry_interval) { io.read_four_byte_int }
        when 0x23u8
          alias_value = once(id, @topic_alias) { io.read_int }
          # 3.3.2.3.4
          raise Error::ProtocolError.new(0x94u8, "topic alias 0") if alias_value.zero?
          @topic_alias = alias_value
        when 0x08u8
          self.response_topic = once(id, @response_topic) { io.read_string }
        when 0x09u8
          self.correlation_data = once(id, @correlation_data) { io.read_bytes }
        when 0x03u8
          self.content_type = once(id, @content_type) { io.read_string }
        when 0x0Bu8
          value = io.read_variable_byte_int
          validate_subscription_identifier(value)
          (@subscription_identifiers ||= [] of UInt32) << value
        else
          return false
        end
        true
      end
    end

    struct SubscribeProperties
      include Properties

      # 3.8.2.1.2. Not repeatable here, a SUBSCRIBE has at most one.
      field subscription_identifier : UInt32?, range: (1..MAX_PAYLOAD_SIZE)

      def initialize(*, subscription_identifier : UInt32? = nil,
                     user_properties : Array(StringPair)? = nil)
        self.subscription_identifier = subscription_identifier
        self.user_properties = user_properties
      end

      protected def encode(io : IO?) : Int32
        (@subscription_identifier.try { |id| write_subscription_identifier(io, id) } || 0) +
          write(io, 0x26u8, @user_properties)
      end

      protected def decode(io : IO, id : UInt8) : Bool
        case id
        when 0x0Bu8
          self.subscription_identifier = once(id, @subscription_identifier) { io.read_variable_byte_int }
        else
          return false
        end
        true
      end
    end

    struct DisconnectProperties
      include Properties

      # 3.14.2.2.2: absent means the value from CONNECT stands, which this struct
      # cannot know, so no default.
      field session_expiry_interval : UInt32?
      field reason_string : String?
      field server_reference : String?

      def initialize(*, @session_expiry_interval : UInt32? = nil,
                     reason_string : String? = nil,
                     server_reference : String? = nil,
                     user_properties : Array(StringPair)? = nil)
        self.reason_string = reason_string
        self.server_reference = server_reference
        self.user_properties = user_properties
      end

      protected def encode(io : IO?) : Int32
        write(io, 0x11u8, @session_expiry_interval) +
          write(io, 0x1Fu8, @reason_string) +
          write(io, 0x1Cu8, @server_reference) +
          write(io, 0x26u8, @user_properties)
      end

      protected def decode(io : IO, id : UInt8) : Bool
        case id
        when 0x11u8
          self.session_expiry_interval = once(id, @session_expiry_interval) { io.read_four_byte_int }
        when 0x1Fu8
          self.reason_string = once(id, @reason_string) { io.read_string }
        when 0x1Cu8
          self.server_reference = once(id, @server_reference) { io.read_string }
        else
          return false
        end
        true
      end
    end

    struct AuthProperties
      include Properties

      field authentication_method : String?
      field authentication_data : Bytes?
      field reason_string : String?

      def initialize(*, authentication_method : String? = nil,
                     authentication_data : Bytes? = nil,
                     reason_string : String? = nil,
                     user_properties : Array(StringPair)? = nil)
        self.authentication_method = authentication_method
        self.authentication_data = authentication_data
        self.reason_string = reason_string
        self.user_properties = user_properties
      end

      protected def encode(io : IO?) : Int32
        write(io, 0x15u8, @authentication_method) +
          write(io, 0x16u8, @authentication_data) +
          write(io, 0x1Fu8, @reason_string) +
          write(io, 0x26u8, @user_properties)
      end

      protected def decode(io : IO, id : UInt8) : Bool
        case id
        when 0x15u8
          self.authentication_method = once(id, @authentication_method) { io.read_string }
        when 0x16u8
          self.authentication_data = once(id, @authentication_data) { io.read_bytes }
        when 0x1Fu8
          self.reason_string = once(id, @reason_string) { io.read_string }
        else
          return false
        end
        true
      end
    end

    # Reason String and User Property (3.4.2.2, 3.9.2.1, 3.11.2.1). One struct
    # serves all six ack packets; the aliases name it per packet.
    struct AckProperties
      include Properties

      field reason_string : String?

      def initialize(*, reason_string : String? = nil,
                     user_properties : Array(StringPair)? = nil)
        self.reason_string = reason_string
        self.user_properties = user_properties
      end

      protected def encode(io : IO?) : Int32
        write(io, 0x1Fu8, @reason_string) +
          write(io, 0x26u8, @user_properties)
      end

      protected def decode(io : IO, id : UInt8) : Bool
        case id
        when 0x1Fu8
          self.reason_string = once(id, @reason_string) { io.read_string }
        else
          return false
        end
        true
      end
    end

    alias PubAckProperties = AckProperties
    alias SubAckProperties = AckProperties
    alias UnsubAckProperties = AckProperties

    # Unsubscribe carries only User Property (3.10.2.1).
    struct UnsubscribeProperties
      include Properties

      def initialize(*, user_properties : Array(StringPair)? = nil)
        self.user_properties = user_properties
      end

      protected def encode(io : IO?) : Int32
        write(io, 0x26u8, @user_properties)
      end

      protected def decode(io : IO, id : UInt8) : Bool
        false
      end
    end
  end
end
