//! pico_runner — Bare-metal entry point for checkm8-a5 on Raspberry Pi Pico (RP2040).
//!
//! This crate provides the hardware glue layer. It implements the `UsbHost` trait
//! from `core_logic` using RP2040 peripherals.
//!
//! **Important**: This code is designed to compile for `thumbv6m-none-eabi`.
//! Correctness is implied by:
//! 1. Successful compilation for the target.
//! 2. All `core_logic` unit tests passing on the host.

#![no_std]
#![no_main]

use core_logic::{ExploitEngine, StepResult, UsbError, UsbHost};
use panic_halt as _;

// RP2040 PAC (Peripheral Access Crate) and HAL
use rp2040_hal as hal;
use hal::pac;

/// RP2040-based USB host implementing `core_logic::UsbHost`.
///
/// On real hardware this would use the RP2040's USB device controller,
/// an external MAX3421E host controller (as in the original Arduino version),
/// or bit-banged USB via PIO.
///
/// This stub compiles but all USB operations return `TransferFailed`.
/// A full implementation requires platform-specific USB host register
/// manipulation, which cannot be validated without hardware.
#[derive(Default)]
pub struct Rp2040UsbHost;

impl UsbHost for Rp2040UsbHost {
    fn control_transfer(
        &mut self,
        _request_type: u8,
        _request: u8,
        _value: u16,
        _index: u16,
        _data: &mut [u8],
    ) -> Result<usize, UsbError> {
        // Stub: real implementation would:
        // 1. Build SETUP packet in USB host FIFO
        // 2. Dispatch token (SETUP → IN/OUT → status)
        // 3. Return byte count or error
        //
        // On RP2040, a full USB host implementation requires:
        // - PIO-based bit-banging (USB 1.1 low/full speed signaling)
        // - Or external MAX3421E over SPI
        // - Or the built-in USB device controller configured in host mode
        Err(UsbError::TransferFailed)
    }

    fn delay_us(&mut self, us: u32) {
        // Busy-wait: ~8 cycles per NOP at 125MHz = 64ns per NOP.
        // Each iteration is ~256 ns; adjust multiplier to approximate 1µs.
        for _ in 0..(us >> 2) {
            cortex_m::asm::nop();
        }
    }
}

/// Cortex-M runtime entry point.
#[cortex_m_rt::entry]
fn main() -> ! {
    // Take ownership of RP2040 peripherals (required by PAC safety model).
    let _peripherals = pac::Peripherals::take().unwrap();

    // Initialize the USB host abstraction and exploit engine.
    let usb_host = Rp2040UsbHost;
    let mut engine = ExploitEngine::new(usb_host);

    // Drive the exploit state machine.
    // Each call to step() performs one discrete action.
    loop {
        match engine.step() {
            Ok(StepResult::Complete) => break,
            Ok(StepResult::Continue) => {}
            Err(_e) => {
                // In a real implementation, error recovery logic would go here.
                break;
            }
        }
    }

    // Signal completion (on real hardware: blink LED, UART message, etc.)
    // For now, halt.
    loop {
        cortex_m::asm::wfi();
    }
}
