require "../io"

module MQTT
  module Protocol
    alias StringPair = {String, String}

    # A property section (2.2.2) without the properties themselves: the length
    # prefix, the loop over the section, and User Property, which every section
    # can have. A struct per packet type adds the rest with `field`, `#encode`
    # and `#decode`.
    #
    # Every property is nilable, and nil means absent. The reader of a property
    # with a `default:` applies the MQTT default, so that a consumer doesn't
    # need to know it; the default is never written to the wire.
    module Properties
      @user_properties : Array(StringPair)?

      macro included
        # Parse a section, bounded by `remaining`, the bytes left in the packet.
        def self.from_io(io : MQTT::Protocol::IO, remaining : UInt32) : self
          properties = new
          properties.read(io, remaining)
          properties
        end

        # What a v3 packet, which has no properties, means in v5 terms.
        def self.v3_equivalent : self
          new
        end
      end

      # Whether no property is set.
      def empty? : Bool
        encode(nil).zero?
      end

      # Wire size, including the length prefix.
      def bytesize : Int32
        size = encode(nil)
        IO.variable_byte_int_size(size) + size
      end

      def to_io(io : IO) : Nil
        io.write_variable_byte_int(encode(nil))
        encode(io)
      end

      # Returns a new empty array when absent, so appending to it has no effect.
      # Assign a whole array instead, and use `#user_properties?` to not allocate.
      def user_properties : Array(StringPair)
        @user_properties || [] of StringPair
      end

      def user_properties? : Array(StringPair)?
        @user_properties
      end

      def user_properties=(value : Array(StringPair)?)
        value.try &.each do |key, val|
          IO.validate_field_bytesize("user_properties key", key.bytesize)
          IO.validate_field_bytesize("user_properties value", val.bytesize)
        end
        # So that a constructed section equals a decoded one.
        @user_properties = value.try { |list| list unless list.empty? }
      end

      # Write the set properties to `io`, if given. Returns their size, so the
      # reported size can't differ from what is written.
      protected abstract def encode(io : IO?) : Int32

      # Read the value of property `id`. Returns false if the section can't
      # have it.
      protected abstract def decode(io : IO, id : UInt8) : Bool

      protected def read(io : IO, remaining : UInt32) : Nil
        io.ensure_packet_budget(remaining)
        size = io.read_variable_byte_int
        if size > io.remaining_in_packet
          raise Error::ProtocolError.new(0x81u8, "properties length #{size} exceeds #{io.remaining_in_packet} bytes remaining")
        end
        rest = io.remaining_in_packet - size # what follows the section
        while io.remaining_in_packet > rest
          id = io.read_byte
          if id == 0x26u8
            (@user_properties ||= [] of StringPair) << io.read_string_pair
          elsif !decode(io, id)
            raise Error::ProtocolError.new(0x81u8, "unknown property 0x#{id.to_s(16)}")
          end
        end
        if io.remaining_in_packet < rest
          raise Error::ProtocolError.new(0x81u8, "malformed properties: read past the section")
        end
      rescue ex : ArgumentError # from a setter
        raise Error::ProtocolError.new(0x82u8, ex.message)
      end

      # Declare a property with a reader and a setter. An Int property with a
      # `default:` also gets a `?` reader, which is nil when absent. A Bool one
      # only has the `?` reader. The setter raises `ArgumentError` for a value
      # outside `range:`, and for a string that is too long to encode.
      private macro field(decl, default = nil, range = nil)
        @{{ decl }}

        {% if default.is_a?(BoolLiteral) %}
          def {{ decl.var }}? : Bool
            (value = @{{ decl.var }}).nil? ? {{ default }} : value
          end
        {% elsif default %}
          def {{ decl.var }}
            @{{ decl.var }} || {{ default }}
          end

          def {{ decl.var }}? : {{ decl.type }}
            @{{ decl.var }}
          end
        {% else %}
          def {{ decl.var }} : {{ decl.type }}
            @{{ decl.var }}
          end
        {% end %}

        def {{ decl.var }}=(value : {{ decl.type }})
          {% if range %}
            unless value.nil? || {{ range }}.includes?(value)
              raise ArgumentError.new("{{ decl.var }} must be in {{ range }}, got #{value}")
            end
          {% end %}
          if value.is_a?(String | Bytes)
            IO.validate_field_bytesize("{{ decl.var }}", value.bytesize)
          end
          @{{ decl.var }} = value
        end
      end

      # Yields to read a property that can only occur once (2.2.2.2).
      private def once(id : UInt8, current, &)
        return yield if current.nil?
        raise Error::ProtocolError.new(0x82u8, "duplicate property 0x#{id.to_s(16)}")
      end

      # A value other than 0 or 1 is a Protocol Error (3.1.2.11.6 and others).
      # 3.3.2.3.2 doesn't say so for Payload Format Indicator. Rejecting it there
      # too is intentional, as a malformed packet (2.4).
      private def read_bool(io : IO, id : UInt8) : Bool
        value = io.read_byte
        return value == 1u8 if value <= 1u8
        raise Error::ProtocolError.new(0x82u8, "property 0x#{id.to_s(16)} must be 0 or 1, got #{value}")
      end

      # [MQTT-3.3.2-14], [MQTT-4.7.3-1]
      private def validate_response_topic(topic : String?) : Nil
        return if topic.nil?
        if topic.empty? || topic.includes?('#') || topic.includes?('+')
          raise ArgumentError.new("response_topic cannot be empty or contain wildcards")
        end
      end

      # Write one property to `io`, if given. Returns its size.
      private def write(io : IO?, id : UInt8, value : Nil) : Int32
        0
      end

      private def write(io : IO?, id : UInt8, value : Bool) : Int32
        write(io, id, value ? 1u8 : 0u8)
      end

      private def write(io : IO?, id : UInt8, value : UInt8) : Int32
        if io
          io.write_byte id
          io.write_byte value
        end
        2
      end

      private def write(io : IO?, id : UInt8, value : UInt16) : Int32
        if io
          io.write_byte id
          io.write_int value
        end
        3
      end

      private def write(io : IO?, id : UInt8, value : UInt32) : Int32
        if io
          io.write_byte id
          io.write_four_byte_int value
        end
        5
      end

      private def write(io : IO?, id : UInt8, value : String) : Int32
        write(io, id, value.to_slice)
      end

      private def write(io : IO?, id : UInt8, value : Bytes) : Int32
        if io
          io.write_byte id
          io.write_bytes value
        end
        3 + value.bytesize
      end

      private def write(io : IO?, id : UInt8, value : Array(StringPair)) : Int32
        value.sum do |key, val|
          if io
            io.write_byte id
            io.write_string_pair key, val
          end
          5 + key.bytesize + val.bytesize
        end
      end

      private def write_subscription_identifier(io : IO?, value : UInt32) : Int32
        if io
          io.write_byte 0x0Bu8
          io.write_variable_byte_int value
        end
        1 + IO.variable_byte_int_size(value)
      end
    end
  end
end
