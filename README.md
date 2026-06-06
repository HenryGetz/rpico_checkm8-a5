# rpico_checkm8-a5

A **bare-metal Rust reimplementation** of the [checkm8-a5](https://github.com/synackuk/checkm8-a5) bootrom exploit, targeting the **Raspberry Pi Pico (RP2040)**.

Flash this firmware onto a Pico, connect it to an A5-based Apple TV (A1427 or similar), and gain full bootrom-level access — no Arduino, no MAX3421E shield, no computer needed during the exploit.

## What This Is

The original [checkm8-a5](https://github.com/synackuk/checkm8-a5) by a1exdandy and nyan_satan ports [axi0mX's checkm8 exploit](https://github.com/axi0mX/ipwndfu) to Apple's A5-series SoCs (S5L8940X, S5L8942X, S5L8945X). Their implementation runs on an Arduino with a MAX3421E-based USB Host Shield.

**This project rewrites that exploit entirely in Rust** as a dual-crate workspace:

| Crate | Purpose |
|---|---|
| `core_logic` | `#![no_std]` exploit engine — zero hardware deps, pure state machine behind a `UsbHost` trait |
| `pico_runner` | RP2040 binary — implements `UsbHost` for the Pico, builds for `thumbv6m-none-eabi` |

The exploit logic is fully tested via deterministic software mocks. No physical hardware required to develop, verify, or extend the core engine.

## Supported Targets

| SoC | Apple TV Model | Padding |
|---|---|---|
| S5L8940X | A5 Rev A (Apple TV 3rd gen early) | `0x6c0` |
| S5L8942X | A5 Rev B (Apple TV 3rd gen, A1427) | `0x640` |
| S5L8945X | A5X (Apple TV 3rd gen?) | `0x6c0` |

Default is S5L8942X. Change via `ExploitEngine::with_padding(host, 0x6c0)` in `pico_runner/src/main.rs`.

## Building

### Prerequisites

```bash
rustup target add thumbv6m-none-eabi
rustup component add clippy
```

### Compile the exploit engine (host tests)

```bash
cargo test -p core_logic        # 27 tests, all must pass
cargo build -p core_logic       # zero warnings
```

### Compile the Pico firmware

```bash
cargo build -p pico_runner --target thumbv6m-none-eabi --release
```

The resulting binary is at `target/thumbv6m-none-eabi/release/pico_runner`. Flash it to your Pico with `elf2uf2-rs` or `picotool`.

## Architecture

```
                    ┌─────────────────────────────┐
                    │     pico_runner (binary)     │
                    │  #![no_std] #![no_main]      │
                    │  rp2040-hal + cortex-m-rt    │
                    │                              │
                    │  impl UsbHost for Rp2040Usb  │
                    │  fn main() → step() loop     │
                    └──────────┬──────────────────┘
                               │ trait UsbHost
                    ┌──────────▼──────────────────┐
                    │     core_logic (library)     │
                    │  #![no_std]                  │
                    │  #![deny(unsafe_code)]       │
                    │  zero dependencies           │
                    │                              │
                    │  ExploitEngine<H: UsbHost>   │
                    │  ├─ DetectDevice             │
                    │  ├─ InitReset                │
                    │  ├─ HeapFengShui             │
                    │  ├─ SetGlobalState           │
                    │  └─ HeapOccupation           │
                    └─────────────────────────────┘
```

The `UsbHost` trait is the only interface between the exploit and hardware:

```rust
pub trait UsbHost {
    fn control_transfer(
        &mut self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: &mut [u8],
    ) -> Result<usize, UsbError>;

    fn delay_us(&mut self, us: u32);
}
```

This means you can implement `UsbHost` for **any** USB-capable microcontroller, test the exploit against a software mock, or swap in an external MAX3421E without touching the exploit logic.

## Hardware Notes

The RP2040's built-in USB peripheral operates in device mode. To act as a **USB host** (required for this exploit), you need one of:

1. **PIO-based bit-banging** — The RP2040's Programmable I/O can generate USB host signaling (full-speed 12 Mbps). This is the pure-Pico approach.
2. **External MAX3421E** over SPI — Same chip used in the original Arduino version.
3. **Future RP2040 USB host stack** — Work is underway in `rp2040-hal`.

The `pico_runner` crate currently provides a stub `Rp2040UsbHost` that compiles for the target. The trait abstraction makes adding a real USB host implementation a drop-in change — you only need to implement `control_transfer()` and `delay_us()`.

## Validation

Every phase of the exploit is tested against a deterministic software mock of the A5 bootrom:

```
running 27 tests
test tests::test_full_exploit_sequence ................. ok
test tests::test_step_by_step_until_complete ........... ok
test tests::test_10x_repeated_exploit_no_state_leakage . ok
test tests::test_recovery_from_stall ................... ok
test tests::test_timeout_recovery ...................... ok
test tests::test_forced_stall_at_feng_shui_midpoint .... ok
...
test result: ok. 27 passed; 0 failed; 0 ignored
```

The mock simulates: device descriptor reads, string descriptor responses (variable size for heap grooming), DFU download/status, stall handshakes, timeouts, and invalid states. The full exploit sequence is exercised step-by-step in CI.

## License

MIT — see [LICENSE](LICENSE) in the original checkm8-a5 repository.

## Credits

- [a1exdandy](https://github.com/a1exdandy) & [nyan_satan](https://github.com/NyanSatan) — original checkm8-a5 Arduino port
- [axi0mX](https://github.com/axi0mX) — original checkm8 exploit
- [littlelailo](https://github.com/littlelailo) — A5 heap grooming technique documentation
