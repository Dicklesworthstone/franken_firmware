//! FrankenSpeaker CLI & Virtual House runner (`franken-speaker`).

#![forbid(unsafe_code)]

mod source_runtime_cli;

use franken_board_profile::canonical_board_catalog;
#[cfg(feature = "harness")]
use franken_speaker::run_virtual_house_campaign;
use std::env;
use std::process::ExitCode;

/// The campaign `--virtual-house` runs. The tests below run the same one, so they judge what the command line does.
#[cfg(feature = "harness")]
const SEED: u64 = 0x2026_1104;
#[cfg(feature = "harness")]
const BLOCKS: u64 = 250;

/// Whether a Virtual House report meets every gate the exit code of `--virtual-house` stands for: the fleet is a
/// unified mixed S1/S2 group, the skew target was met by a measurement, the video-sync bound holds, and the
/// evidence is complete. A report whose critical evidence could not be stored (`evidence_complete == false`) is
/// incomplete and, in the words of its own documentation, "must not be read as a clean pass", so it cannot exit 0.
#[cfg(feature = "harness")]
fn virtual_house_passes(report: &franken_speaker::VirtualHouseReport) -> bool {
    report.unified_mixed_s1_s2
        && report.within_2ms_skew_target
        && report.video_sync_within_40ms_gate
        && report.evidence_complete
}

/// `--platform-startup [--entropy-provider NAME]`: bring the platform layer up over the kernel backend and print one `FFW_PLATFORM:*`
/// line per capability (`P02` / `ffw-jub`; contract `docs/contracts/p02.md`). Only a big-endian 32-bit MIPS or PowerPC build has a
/// kernel backend, the Linux leaf `franken-platform-linux`. This function constructs nothing: it calls
/// `platform_start::check_device_with`, which goes through `bring_up_device_with`, the one place the device speaker builds a layer or
/// the backend (a source test pins that), so the clock, wakeup and entropy the device runs on come from the platform layer and not
/// from a stand-in. The entropy provider is the default (`getrandom`) unless the command line names another: the selection is
/// explicit and no failure of one provider ever picks the other. Exit 0 when every capability passed, 3 when startup was refused (a
/// typed refusal, printed), 2 on a target that has no kernel backend or on a malformed `--platform-startup` argument.
#[cfg(all(
    target_os = "linux",
    target_endian = "big",
    target_pointer_width = "32",
    any(target_arch = "mips", target_arch = "powerpc")
))]
fn platform_startup(
    selection: franken_speaker::platform_start::EntropySelection,
    diagnostic: bool,
) -> ExitCode {
    let report = franken_speaker::platform_start::check_device_with(selection);
    print!("{}", report.markers());
    // The existing startup command stays byte-exact for its QEMU receipt.
    // The human diagnostic command also explains the safe next action.
    if diagnostic && let Some(message) = report.diagnostic() {
        eprintln!("{message}");
    }
    ExitCode::from(report.exit_status())
}

#[cfg(not(all(
    target_os = "linux",
    target_endian = "big",
    target_pointer_width = "32",
    any(target_arch = "mips", target_arch = "powerpc")
)))]
fn platform_startup(
    _selection: franken_speaker::platform_start::EntropySelection,
    diagnostic: bool,
) -> ExitCode {
    if diagnostic {
        eprintln!(
            "this build has no kernel backend: franken-platform-linux exists for big-endian 32-bit MIPS and PowerPC only, \
         so platform startup needs a device build. Use a Linux big-endian MIPS or PowerPC build matching the board; no simulated backend is substituted."
        );
    } else {
        eprintln!(
            "this build has no kernel backend: franken-platform-linux exists for big-endian 32-bit MIPS and PowerPC only, \
             so --platform-startup runs on a device build"
        );
    }
    ExitCode::from(2)
}

/// `--services`: print which native services this build selected, one `FFW_SERVICE:` line each (`P01` BLK-006; the text is
/// `franken_speaker::services::markers`). This is the composition root's caller of the compile-time selection, so the service
/// Cargo features change what the binary does: a build that selects a service prints it as selected, unimplemented and
/// unqualified, one that does not prints it as absent, and neither prints it ready. It starts nothing and exits 0.
fn services() -> ExitCode {
    print!("{}", franken_speaker::services::markers());
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    // The harness is a test tool: only a build with the `harness` feature runs it by default.
    let default_mode = if cfg!(feature = "harness") {
        "--virtual-house"
    } else {
        "--catalog"
    };
    let mode = args.get(1).map(String::as_str).unwrap_or(default_mode);

    match mode {
        "--source-loopback-send" | "--source-loopback-receive" => {
            source_runtime_cli::main(mode, &args[2..])
        }
        #[cfg(feature = "harness")]
        "--source-loopback-render" => source_runtime_cli::main(mode, &args[2..]),
        "--services" => services(),
        "--catalog" => {
            let catalog = canonical_board_catalog();
            match serde_json::to_string_pretty(&catalog) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("serialization error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "--platform-startup" | "--platform-diagnose" => {
            match franken_speaker::platform_start::parse_startup_args(&args[2..]) {
                Ok(selection) => platform_startup(selection, mode == "--platform-diagnose"),
                Err(message) => {
                    eprintln!("{mode}: {message}");
                    ExitCode::from(franken_speaker::platform_start::EXIT_USAGE)
                }
            }
        }
        #[cfg(feature = "harness")]
        "--virtual-house" | "--self-test" => match run_virtual_house_campaign(SEED, BLOCKS) {
            Ok(report) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
                if virtual_house_passes(&report) {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(err) => {
                eprintln!("virtual house failure: {err}");
                ExitCode::FAILURE
            }
        },
        // The durable control plane as a process over a regular file (N02): `init` makes the file, `run` boots the plane over it,
        // so a test can restart the owner as a NEW process. Harness builds on unix only; any other build reports the usage text.
        #[cfg(all(unix, feature = "harness"))]
        franken_speaker::control_restart::MODE => {
            franken_speaker::control_restart::main(&args[2..])
        }
        #[cfg(not(feature = "harness"))]
        "--virtual-house" | "--self-test" | "--source-loopback-render" => {
            eprintln!(
                "this build has no offline harness; rebuild with `--features harness` to run {mode}"
            );
            ExitCode::from(2)
        }
        other => {
            eprintln!(
                "Usage: franken-speaker [--catalog|--services|--platform-startup [--entropy-provider NAME]|--platform-diagnose [--entropy-provider NAME]|--virtual-house|--self-test] \
                 (got {other}); --services prints which native services this build selected, \
                 --virtual-house and --self-test need a build with `--features harness`, \
                 --platform-startup and --platform-diagnose need a big-endian MIPS or PowerPC device build; \
                 --platform-diagnose also prints a safe next action for a startup refusal"
            );
            ExitCode::from(2)
        }
    }
}

#[cfg(all(test, feature = "harness"))]
mod tests {
    use super::*;
    use franken_speaker::VirtualHouseReport;
    use std::sync::OnceLock;

    /// The report `--virtual-house` prints, computed once for all the tests below.
    fn nominal() -> &'static VirtualHouseReport {
        static REPORT: OnceLock<VirtualHouseReport> = OnceLock::new();
        REPORT.get_or_init(|| {
            run_virtual_house_campaign(SEED, BLOCKS).expect("the campaign `--virtual-house` runs")
        })
    }

    #[test]
    fn the_nominal_virtual_house_campaign_still_exits_zero() {
        let report = nominal();
        // A healthy sink stores the campaign summary, so requiring complete evidence costs the nominal run nothing.
        assert!(report.evidence_complete);
        assert!(report.unified_mixed_s1_s2);
        assert!(report.within_2ms_skew_target);
        assert!(report.video_sync_within_40ms_gate);
        assert!(virtual_house_passes(report));
    }

    #[test]
    fn a_report_with_incomplete_evidence_cannot_exit_zero_although_the_old_condition_passed_it() {
        // Planted: the nominal report with only its evidence flag cleared, which is what a sink that could not store
        // the campaign summary produces (the harness's own tests show a zero-capacity sink doing exactly that).
        let mut report = nominal().clone();
        report.evidence_complete = false;
        assert!(
            report.unified_mixed_s1_s2
                && report.within_2ms_skew_target
                && report.video_sync_within_40ms_gate,
            "the exit condition as it stood, without the evidence term, called this a pass"
        );
        assert!(!virtual_house_passes(&report));
    }

    #[test]
    fn each_of_the_four_gates_alone_is_enough_to_fail_the_exit() {
        for gate in [
            "unified_mixed_s1_s2",
            "within_2ms_skew_target",
            "video_sync_within_40ms_gate",
            "evidence_complete",
        ] {
            let mut report = nominal().clone();
            match gate {
                "unified_mixed_s1_s2" => report.unified_mixed_s1_s2 = false,
                "within_2ms_skew_target" => report.within_2ms_skew_target = false,
                "video_sync_within_40ms_gate" => report.video_sync_within_40ms_gate = false,
                "evidence_complete" => report.evidence_complete = false,
                other => panic!("unknown gate {other}"),
            }
            assert!(!virtual_house_passes(&report), "{gate}");
        }
    }
}
