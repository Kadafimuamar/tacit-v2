//! bridge-operator: see README.md.

use bridge_operator::blocks::{header_run, shown, BlockSource};
use bridge_operator::relay::{Deployment, Limits, Resume, DEFAULT_MAX_STEP_BYTES};
use bridge_operator::rpc::Rpc;
use bridge_operator::util::{hex, unhex_n, write_atomic};
use bridge_operator::{ethlog, mint, relay};
use std::collections::BTreeMap;
use std::path::PathBuf;

const USAGE: &str = "\
bridge-operator <command> [--option value]...

  headers  --from-height A --to-height B [--per-call N]
           (blocks: --blocks-dir DIR and/or --bitcoin-rpc URL)
  relay    --gate-chain-id N --gate-address 0x.. --genesis-height H --to-height T --blocks-dir DIR --out DIR
           [--bitcoin-rpc URL] [--log FILE] [--genesis-anchor 0x..] [--genesis-digest 0x..]
           [--resume-height S] [--expect-digest 0x..] [--attested-crossouts N]
           [--max-step-bytes N] [--max-step-inputs N] [--max-step-blocks N]
  mint     --gate-chain-id N --gate-address 0x.. --genesis-height H --at-height S --blocks-dir DIR --burns FILE --out DIR
           [--bitcoin-rpc URL] [--log FILE] [--genesis-anchor 0x..] [--genesis-digest 0x..]
           [--expect-digest 0x..] [--attested-crossouts N]
  log      --eth-rpc URL --gate-chain-id N --gate-address 0x.. --from-block N --out FILE [--to-block finalized|N] [--chunk N]

The bitcoind URL may also come from the environment variable BITCOIN_RPC_URL. README.md explains every option.";

struct Args(BTreeMap<String, String>);

impl Args {
    fn parse(rest: &[String], known: &[&str]) -> Result<Args, String> {
        let mut m = BTreeMap::new();
        let mut i = 0;
        while i < rest.len() {
            let name = rest[i].strip_prefix("--").ok_or_else(|| format!("expected an option, got {:?}", rest[i]))?;
            if !known.contains(&name) {
                return Err(format!("unknown option --{name}"));
            }
            let value = rest.get(i + 1).ok_or_else(|| format!("--{name} needs a value"))?;
            if m.insert(name.to_string(), value.clone()).is_some() {
                return Err(format!("--{name} given twice"));
            }
            i += 2;
        }
        Ok(Args(m))
    }
    fn opt(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }
    fn req(&self, name: &str) -> Result<&str, String> {
        self.opt(name).ok_or_else(|| format!("--{name} is required"))
    }
    fn num(&self, name: &str) -> Result<Option<u64>, String> {
        self.opt(name).map(|v| v.replace('_', "").parse::<u64>().map_err(|_| format!("--{name}: {v:?} is not a whole number"))).transpose()
    }
    fn req_num(&self, name: &str) -> Result<u64, String> {
        self.num(name)?.ok_or_else(|| format!("--{name} is required"))
    }
    fn word(&self, name: &str) -> Result<Option<[u8; 32]>, String> {
        self.opt(name).map(|v| unhex_n::<32>(v, &format!("--{name}"))).transpose()
    }
}

fn source(a: &Args) -> Result<BlockSource, String> {
    let url = a.opt("bitcoin-rpc").map(str::to_string).or_else(|| std::env::var("BITCOIN_RPC_URL").ok().filter(|u| !u.trim().is_empty()));
    let rpc = url.map(|u| Rpc::new(&u)).transpose()?;
    let dir = a.opt("blocks-dir").map(PathBuf::from);
    if dir.is_none() && rpc.is_none() {
        return Err("no block source: give --blocks-dir, --bitcoin-rpc (or BITCOIN_RPC_URL), or both".into());
    }
    Ok(BlockSource { dir, rpc })
}

fn deployment(a: &Args) -> Result<Deployment, String> {
    Ok(Deployment {
        chain_id: a.req_num("gate-chain-id")?,
        gate: unhex_n::<20>(a.req("gate-address")?, "--gate-address")?,
        genesis_height: a.req_num("genesis-height")?,
        genesis_anchor: a.word("genesis-anchor")?,
        genesis_digest: a.word("genesis-digest")?,
    })
}

fn log_file(a: &Args, dep: &Deployment) -> Result<Option<ethlog::LogFile>, String> {
    a.opt("log").map(|p| ethlog::load(&PathBuf::from(p), dep.chain_id, &dep.gate)).transpose()
}

const STATE: [&str; 10] = [
    "gate-chain-id", "gate-address", "genesis-height", "genesis-anchor", "genesis-digest", "blocks-dir", "bitcoin-rpc", "log",
    "expect-digest", "attested-crossouts",
];

fn run(cmd: &str, rest: &[String]) -> Result<(), String> {
    match cmd {
        "headers" => {
            let a = Args::parse(rest, &["from-height", "to-height", "per-call", "blocks-dir", "bitcoin-rpc"])?;
            let (from, to) = (a.req_num("from-height")?, a.req_num("to-height")?);
            let headers = header_run(&source(&a)?, from, to)?;
            let per_call = a.num("per-call")?.unwrap_or(0) as usize;
            // one line per `advanceTip(bytes headers)` call: the headers, oldest first, 80 bytes each
            for chunk in headers.chunks(if per_call == 0 { headers.len() } else { per_call }) {
                println!("0x{}", hex(&chunk.concat()));
            }
            let first_prev: [u8; 32] = headers[0][4..36].try_into().unwrap();
            let tip = cxfer_core::bitcoin::double_sha256(headers.last().unwrap());
            eprintln!(
                "{} headers, heights {from}..{to}. The relay must already hold the block before the first: {} (as explorers print it: {}). Last: {} ({}).",
                headers.len(),
                hex(&first_prev),
                shown(&first_prev),
                hex(&tip),
                shown(&tip)
            );
            Ok(())
        }
        "relay" => {
            let mut known = STATE.to_vec();
            known.extend(["to-height", "out", "resume-height", "max-step-bytes", "max-step-inputs", "max-step-blocks"]);
            let a = Args::parse(rest, &known)?;
            let dep = deployment(&a)?;
            let src = source(&a)?;
            if src.dir.is_none() {
                return Err("--blocks-dir is required: it is the cache the mirror is rebuilt from on every start".into());
            }
            let log = log_file(&a, &dep)?;
            let resume = Resume {
                height: a.num("resume-height")?.unwrap_or(dep.genesis_height),
                attested_crossouts: a.num("attested-crossouts")?,
                expect_digest: a.word("expect-digest")?,
            };
            let lim = Limits {
                max_step_bytes: a.num("max-step-bytes")?.unwrap_or(DEFAULT_MAX_STEP_BYTES),
                max_step_inputs: a.num("max-step-inputs")?,
                max_step_blocks: a.num("max-step-blocks")?,
            };
            if lim.max_step_bytes > bridge_operator::stream::ZIREN_INPUT_REGION_BYTES {
                return Err(format!("--max-step-bytes is above the Ziren guest's input region ({} bytes)", bridge_operator::stream::ZIREN_INPUT_REGION_BYTES));
            }
            let to = a.req_num("to-height")?;
            let out = PathBuf::from(a.req("out")?);
            let mut m = relay::rebuild(&dep, &src, log.as_ref(), &resume)?;
            println!("mirror rebuilt: {} blocks from height {} in {:.3} s", m.rebuilt_blocks, dep.genesis_height, m.rebuild_seconds);
            if log.is_none() {
                println!("no --log: the gate's cross-out log is taken to be empty (the gate refuses the steps if it is not)");
            }
            let manifest = relay::emit(&dep, &src, &mut m, to, &lim, &out)?;
            println!("{} steps written to {}, through height {to}", manifest["steps"].as_array().map_or(0, Vec::len), out.display());
            Ok(())
        }
        "mint" => {
            let mut known = STATE.to_vec();
            known.extend(["at-height", "burns", "out"]);
            let a = Args::parse(rest, &known)?;
            let dep = deployment(&a)?;
            let src = source(&a)?;
            let log = log_file(&a, &dep)?;
            let at = a.req_num("at-height")?;
            let resume = Resume { height: at, attested_crossouts: a.num("attested-crossouts")?, expect_digest: a.word("expect-digest")? };
            let burns = mint::parse_burns(&PathBuf::from(a.req("burns")?))?;
            let out = PathBuf::from(a.req("out")?);
            let m = relay::rebuild(&dep, &src, log.as_ref(), &resume)?;
            let manifest = mint::emit(&m, at, &burns, &out)?;
            println!(
                "mint stream for {} burns written to {}: {} bytes in the input region, public values match; burn root {}, pool root {}",
                burns.len(),
                out.display(),
                manifest["ziren_input_bytes"],
                manifest["bitcoinBurnRoot"],
                manifest["bitcoinPoolRoot"]
            );
            Ok(())
        }
        "log" => {
            let a = Args::parse(rest, &["eth-rpc", "gate-chain-id", "gate-address", "from-block", "to-block", "chunk", "out"])?;
            let rpc = Rpc::new(a.req("eth-rpc")?)?;
            let chain_id = a.req_num("gate-chain-id")?;
            let gate = unhex_n::<20>(a.req("gate-address")?, "--gate-address")?;
            let out = PathBuf::from(a.req("out")?);
            let v = ethlog::read_from_chain(&rpc, chain_id, &gate, a.req_num("from-block")?, a.opt("to-block").unwrap_or("finalized"), a.num("chunk")?.unwrap_or(2000))?;
            write_atomic(&out, format!("{}\n", serde_json::to_string_pretty(&v).unwrap()).as_bytes())?;
            println!(
                "{} entries through Ethereum block {} (time {}), hashing to the gate's crossOutHashAt: written to {}",
                v["cross_out_count"],
                v["to_block"],
                v["complete_through_time"],
                out.display()
            );
            Ok(())
        }
        _ => Err(format!("unknown command {cmd:?}\n\n{USAGE}")),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
        println!("{USAGE}");
        std::process::exit(if args.is_empty() { 2 } else { 0 });
    }
    if let Err(e) = run(&args[0], &args[1..]) {
        eprintln!("bridge-operator: refused: {e}");
        std::process::exit(1);
    }
}
