//! `fake_http_mcp.py`, running. Also used by the tests of the crates above.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use serde_json::Value;

pub struct FakeHttp {
    child: Child,
    pub url: String,
    dir: PathBuf,
}

impl FakeHttp {
    /// Serves with its files in `dir`, which exists.
    pub fn start(dir: &Path, mode: &str) -> Self {
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tw-upstream/tests/fixtures/fake_http_mcp.py"
        );
        std::fs::write(dir.join("mode"), mode).unwrap();
        let mut child = Command::new("python3")
            .args([script.as_ref(), dir.as_os_str()])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        Self {
            child,
            url: line.trim().to_owned(),
            dir: dir.to_path_buf(),
        }
    }

    pub fn set_mode(&self, mode: &str) {
        // Renamed into place: the server may be reading it.
        let new = self.dir.join("mode.new");
        std::fs::write(&new, mode).unwrap();
        std::fs::rename(new, self.dir.join("mode")).unwrap();
    }

    fn requests(&self) -> Vec<Value> {
        let log = std::fs::read_to_string(self.dir.join("requests.jsonl")).unwrap_or_default();
        log.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// The `authorization` of every `tools/call` that reached it, in order.
    pub fn calls(&self) -> Vec<Option<String>> {
        self.requests()
            .iter()
            .filter(|request| request["body"].as_str().unwrap().contains("\"tools/call\""))
            .map(|request| request["auth"].as_str().map(str::to_owned))
            .collect()
    }

    /// How many requests asked for `path`.
    pub fn count(&self, path: &str) -> usize {
        let requests = self.requests();
        requests.iter().filter(|r| r["path"] == path).count()
    }

    /// The paths of the requests whose query or body held `text`, each once.
    #[allow(dead_code)]
    pub fn told(&self, text: &str) -> BTreeSet<String> {
        let holds = |part: &Value| part.as_str().unwrap().contains(text);
        self.requests()
            .iter()
            .filter(|r| holds(&r["query"]) || holds(&r["body"]))
            .map(|r| r["path"].as_str().unwrap().to_owned())
            .collect()
    }
}

impl Drop for FakeHttp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Opens `url` as a browser that follows redirects, without waiting for it.
pub fn browse(url: &str) -> Child {
    let script = "import sys, urllib.request as r; \
                  r.build_opener(r.ProxyHandler({})).open(sys.argv[1]).read()";
    Command::new("python3")
        .args(["-c", script, url])
        .spawn()
        .unwrap()
}
