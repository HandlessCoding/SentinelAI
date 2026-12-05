#![forbid(unsafe_code)]

mod framing;
mod numbers;
mod record;

use framing::{Frame, Framer};
use serde::Serialize;
use std::io::{self, BufRead, BufWriter, Write};
use std::process::ExitCode;

#[derive(Serialize)]
struct Output<'a> {
    schema_version: u8,
    line: u64,
    #[serde(flatten)]
    outcome: Outcome<'a>,
}

#[derive(Serialize)]
#[serde(tag = "outcome", rename_all = "lowercase")]
enum Outcome<'a> {
    Accepted {
        flow: &'a record::Flow,
        missing: &'a [&'static str],
    },
    Rejected {
        reason: &'static str,
    },
}

fn emit(writer: &mut impl Write, line: u64, outcome: Outcome<'_>) -> Result<(), &'static str> {
    serde_json::to_writer(
        &mut *writer,
        &Output {
            schema_version: 1,
            line,
            outcome,
        },
    )
    .map_err(|_| "output write failed")?;
    writer.write_all(b"\n").map_err(|_| "output write failed")
}

fn run(reader: &mut impl BufRead, writer: &mut impl Write) -> Result<(), &'static str> {
    let mut framer = Framer::default();
    let mut line = 0_u64;
    while let Some(frame) = framer.next(reader).map_err(|_| "input read failed")? {
        line = line.checked_add(1).ok_or("line count exceeded")?;
        match frame {
            Frame::Rejected(reason) => emit(writer, line, Outcome::Rejected { reason })?,
            Frame::Record(bytes) => match record::parse(bytes) {
                Ok((flow, missing)) => emit(
                    writer,
                    line,
                    Outcome::Accepted {
                        flow: &flow,
                        missing: &missing,
                    },
                )?,
                Err(()) => emit(
                    writer,
                    line,
                    Outcome::Rejected {
                        reason: "rejected_record",
                    },
                )?,
            },
        }
    }
    writer.flush().map_err(|_| "output write failed")
}

fn main() -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    match run(&mut stdin.lock(), &mut BufWriter::new(stdout.lock())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            let _ = writeln!(io::stderr().lock(), "parser: {reason}");
            ExitCode::FAILURE
        }
    }
}
