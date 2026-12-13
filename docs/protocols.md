# Custom protocols

When a bus speaks something Arbiter has no dissector for (a proprietary body bus, a new EV battery protocol, an industrial device), describe it in a protocol file and Arbiter decodes it like a built-in protocol: it gets its own protocol column value, a node in the protocol tree with byte highlighting, filter fields, plots and a summary line.

![Protocol builder](screenshots/protocol-builder.png)

## The file

```json
{
  "name": "body",
  "title": "Body bus",
  "messages": [
    {
      "name": "Doors",
      "id": "0x19B",
      "mask": "0x7FF",
      "extended": false,
      "summary": "locks={locks} speed={speed}",
      "fields": [
        {"name": "locks", "start_bit": 16, "length": 4, "values": {"15": "all locked", "0": "all unlocked"}},
        {"name": "speed", "start_byte": 3, "length": 16, "endian": "big", "scale": 0.01, "unit": "km/h"},
        {"name": "temp", "start_byte": 5, "length": 8, "signed": true, "offset": -40, "unit": "degC"}
      ]
    }
  ]
}
```

- `name` becomes the filter prefix (`body.locks`). It must be an identifier and cannot be a built-in protocol name or a reserved word.
- A message matches frames where `id & mask == frame_id & mask`. `extended` restricts it to 11-bit (`false`) or 29-bit (`true`) frames; omit it to match both. A frame too short for the fields does not match.
- `start_bit` counts from the least significant bit of byte 0 upward (Intel numbering). `start_byte` is shorthand for `start_bit = 8 * start_byte`. With `"endian": "big"`, the bytes from `start_byte` are read most significant first.
- `length` is 1 to 64 bits. `signed`, `scale`, `offset` and `unit` give the physical value `raw * scale + offset`. `values` names raw values.
- `summary` is the Info column; `{field}` is replaced by the field's display value.

## Using it

- **GUI:** Analyze > Define protocol (Ctrl+P), or right-click a frame and choose Define protocol for its ID. The builder validates as you type and previews the decoding on frames from the open capture. *Use for this session* applies it immediately; *Save and enable* writes the file and adds it to Settings > Dissection > Custom protocol files.
- **CLI:** `arbiter protocol new body.json --name body` writes a starter; `arbiter protocol validate body.json` checks it and lists its fields; `arbiter protocol add body.json` enables it.
- **MCP:** `define_protocol(spec, save_path?)`. An agent can define a protocol from its own findings and then filter on it.

## Discovering the fields

If you do not know the layout yet, let the analysis tools find it first: the bus map shows which bytes move, `infer` classifies them, `diff` ties bits to actions and `correlate` recovers scaling. Then write down what you learned as a protocol file or export a DBC skeleton.
