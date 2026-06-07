//! pico_runner — Bare-metal entry point for checkm8-a5 on Raspberry Pi Pico (RP2040).
//!
//! This crate provides the hardware glue layer, implementing the token-level
//! `UsbHost` trait from `core_logic` using RP2040 peripherals.
//!
//! # USB Host Implementation Notes
//!
//! The `UsbHost` trait exposes token-level primitives (`send_setup`, `send_out`,
//! `recv_in`, `bus_reset`) that map directly to a MAX3421E USB host controller
//! over SPI — the same chip used in the original Arduino-based checkm8-a5.
//!
//! To use real hardware, connect a MAX3421E module to the RP2040's SPI bus and
//! translate each trait method into the corresponding MAX3421E register sequence:
//!
//! - `bus_reset()`    → write `bmBUSRST` to `rUSBCTL`, wait 10ms, clear
//! - `send_setup()`   → write 8-byte setup packet to `rSUDFIFO`, dispatch `tokSETUP`
//! - `send_out(data)` → write data to `rSNDFIFO`, set `rSNDBC`, dispatch `tokOUT`
//! - `recv_in(data)`  → dispatch `tokIN`, read `rRCVBC`, read from `rRCVFIFO`
//! - `delay_us(us)`   → busy-wait loop or hardware timer
//!
//! Alternatively, the RP2040's PIO blocks can be programmed to bit-bang USB
//! host signaling at full-speed (12 Mbps), avoiding the need for external hardware.
//!
//! This stub compiles for `thumbv6m-none-eabi` and returns errors for all USB
//! operations. It is not functional without a USB host implementation, but all
//! exploit logic is verified via the `core_logic` mock tests.

#![no_std]
#![no_main]

use core_logic::{ExploitEngine, StepResult, UsbError, UsbHost};
use panic_halt as _;

use rp2040_hal as hal;
use hal::pac;

/// RP2040-based USB host stub.
///
/// Returns `Err(UsbError::TransferFailed)` for all USB operations.
/// Replace with MAX3421E-over-SPI or PIO-based implementation for real hardware.
#[derive(Default)]
pub struct Rp2040UsbHost;

impl UsbHost for Rp2040UsbHost {
    fn bus_reset(&mut self) -> Result<(), UsbError> {
        Err(UsbError::TransferFailed)
    }

    fn send_setup(
        &mut self,
        _bm_request_type: u8,
        _b_request: u8,
        _w_value: u16,
        _w_index: u16,
        _w_length: u16,
    ) -> Result<(), UsbError> {
        Err(UsbError::TransferFailed)
    }

    fn send_out(&mut self, _data: &[u8]) -> Result<(), UsbError> {
        Err(UsbError::TransferFailed)
    }

    fn recv_in(&mut self, _data: &mut [u8]) -> Result<usize, UsbError> {
        Err(UsbError::TransferFailed)
    }

    fn delay_us(&mut self, us: u32) {
        // Busy-wait approximation at 125 MHz (~8 cycles/NOP = 64ns)
        for _ in 0..(us >> 2) {
            cortex_m::asm::nop();
        }
    }
}

/// Cortex-M runtime entry point.
#[cortex_m_rt::entry]
fn main() -> ! {
    let _peripherals = pac::Peripherals::take().unwrap();

    let usb_host = Rp2040UsbHost;
    let mut engine = ExploitEngine::new(usb_host);

    loop {
        match engine.step() {
            Ok(StepResult::Complete) => break,
            Ok(StepResult::Continue) => {}
            Err(_e) => break,
        }
    }

    loop {
        cortex_m::asm::wfi();
    }
}
