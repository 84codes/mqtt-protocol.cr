mqtt-protocol.cr: MQTT 3.1, 3.1.1 and 5.0 wire codec (encode/decode of control packets) in Crystal. Main consumer: LavinMQ.

## Commands
- `crystal spec` - all specs (fast); `crystal spec spec/foo_spec.cr` - one file
- `crystal tool format`
- Lint: `shards install`, `crystal build --no-debug lib/ameba/bin/ameba.cr -o bin/ameba`, then `bin/ameba`

## Scope
- Keep this shard small: it encodes and decodes the wire format and rejects malformed input. Policy, misuse checks on packets the caller builds, and error handling belong in the broker or client that uses it, so don't report their absence here as bugs.

## Rules
- Check every protocol change against the spec: [MQTT 5.0](https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html), [MQTT 3.1.1](https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html). Cite the section (e.g. 3.15.2.1, [MQTT-3.8.3-4]) in a comment where the behavior isn't obvious. Note intentional deviations in a comment and in the PR description.
- No allocations in the PUBLISH and ack encode/decode paths: LavinMQ runs them per message.
- A packet that can't be encoded raises before its first byte: write headers with `IO#write_fixed_header` and put checks before it.

## Specs
- Bug fixes get a regression spec that fails before the fix.

## Git
- Write commits, PR descriptions and comments as the person you work for: never change git `user.name`/`user.email` or pass `--author`, and add no AI attribution.
