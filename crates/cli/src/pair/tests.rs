use super::*;
use clipsync_core::{TrustStatus, TrustStore};
use std::{cell::RefCell, rc::Rc, time::Duration};

fn args(values: &[&str]) -> Result<Action, String> {
    parse(values.iter().map(OsString::from))
}

#[test]
fn arguments() {
    for help in ["-h", "--help"] {
        assert_eq!(args(&[help]), Ok(Action::Help));
        for command in ["listen", "connect"] {
            assert_eq!(args(&[command, help]), Ok(Action::Help));
        }
    }
    for address in ["127.0.0.1:0", "[::1]:0"] {
        assert_eq!(
            args(&["listen", address]),
            Ok(Action::Listen(address.parse().unwrap()))
        );
        assert!(transport::target(args(&["connect", address]).unwrap()).is_err());
    }
    for address in ["127.0.0.1:42", "[::1]:42"] {
        assert_eq!(
            args(&["connect", address]),
            Ok(Action::Connect(address.parse().unwrap(), None))
        );
        assert_eq!(
            args(&["connect", address, "--peer-key", "key"]),
            Ok(Action::Connect(
                address.parse().unwrap(),
                Some("key".into())
            ))
        );
    }
    let addr = "127.0.0.1:42";
    for invalid in [
        &[][..],
        &["listen"],
        &["connect"],
        &["listen", "localhost:1"],
        &["connect", "::1:42"],
        &["listen", addr, "--peer-key", "key"],
        &["connect", addr, "--peer-key"],
        &["connect", addr, "--peer-key", "key", "--peer-key", "key"],
        &["connect", addr, "--other", "key"],
        &["--help", "extra"],
    ] {
        assert!(args(invalid).is_err());
    }
}

#[test]
fn lines() {
    let mut input = &b" 123 456 \r\n123456\n\n"[..];
    for expected in [" 123 456 ", "123456", ""] {
        assert_eq!(&*read_line(&mut input).unwrap(), expected);
    }
    assert_eq!(
        read_line(&mut input).unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    assert!(read_line(&mut &b"yes"[..]).is_err());
    assert!(read_line(&mut &b"\xff\n"[..]).is_err());
    let large = format!("yes{}\n", " ".repeat(256));
    assert!(read_line(&mut large.as_bytes()).is_err());
}

#[derive(Clone, Default)]
struct Output(Rc<RefCell<String>>, Option<Case>);
impl Write for Output {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.1 == Some(Case::WriteFailure) && data.starts_with(b"Verification code:") {
            return Err(io::Error::other("code write failed"));
        }
        self.0
            .borrow_mut()
            .push_str(std::str::from_utf8(data).unwrap());
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.1 == Some(Case::FlushFailure) && self.0.borrow().contains("Verification code:") {
            return Err(io::Error::other("code flush failed"));
        }
        Ok(())
    }
}

struct Driver {
    output: Output,
    requests: mpsc::Receiver<Reply>,
    interrupt: oneshot::Sender<()>,
}

fn terminal() -> (
    Terminal<Output>,
    Driver,
    impl Future<Output = io::Result<()>>,
) {
    let output = Output::default();
    let (sender, requests) = mpsc::channel(1);
    let (interrupt, signal) = oneshot::channel();
    (
        Terminal {
            output: output.clone(),
            requests: sender,
            error: None,
        },
        Driver {
            output,
            requests,
            interrupt,
        },
        async move {
            if signal.await.is_err() {
                std::future::pending::<()>().await;
            }
            Ok(())
        },
    )
}

impl Driver {
    async fn prompt(&mut self, expected: &str) -> Reply {
        let reply = self.requests.recv().await.unwrap();
        assert!(self.output.0.borrow().ends_with(expected));
        reply
    }
    async fn answer(&mut self, expected: &str, value: &str) {
        self.prompt(expected)
            .await
            .send(Ok(Zeroizing::new(value.to_owned())))
            .unwrap();
    }
}

const AUTH: &str = "Allow pairing with this peer? [y/N]: ";
const CODE: &str = "Enter verification code: ";

#[tokio::test]
async fn approval() {
    let (mut terminal, mut driver, _) = terminal();
    for (value, expected) in [
        ("Y", true),
        (" yes ", true),
        ("\tYeS", true),
        ("", false),
        ("n", false),
        ("yes!", false),
    ] {
        let (result, ()) = tokio::join!(terminal.approve(AUTH), driver.answer(AUTH, value));
        assert_eq!(result.unwrap(), expected);
    }
    let (result, ()) = tokio::join!(terminal.approve(AUTH), async {
        driver
            .prompt(AUTH)
            .await
            .send(Err(io::Error::other("read error")))
            .unwrap();
    });
    assert!(result.is_err());
}

#[derive(Clone, Copy, PartialEq)]
enum Case {
    Success,
    Trusted,
    Asymmetric,
    Reject,
    Wrong,
    Malformed,
    WriteFailure,
    FlushFailure,
    Cancel,
    Eof,
    CodeCancel,
    CodeEof,
    Disconnect,
}

async fn drive(mut left: Driver, mut right: Driver, case: Case, server: &Endpoint) {
    if case == Case::Trusted {
        return;
    }
    match case {
        Case::Reject => left.answer(AUTH, "no").await,
        Case::Cancel => {
            let mut waiting = left.prompt(AUTH).await;
            left.interrupt.send(()).unwrap();
            waiting.closed().await;
        }
        Case::Eof => left.prompt(AUTH).await.send(Err(cancelled())).unwrap(),
        _ => {
            left.answer(AUTH, "Y").await;
            if matches!(case, Case::WriteFailure | Case::FlushFailure) {
                return;
            }
            let mut entry = right.prompt(CODE).await;
            match case {
                Case::CodeCancel => {
                    right.interrupt.send(()).unwrap();
                    entry.closed().await;
                    return;
                }
                Case::CodeEof => {
                    entry.send(Err(cancelled())).unwrap();
                    return;
                }
                Case::Disconnect => {
                    server.close().await;
                    entry.closed().await;
                    return;
                }
                _ => {}
            }
            let code = left
                .output
                .0
                .borrow()
                .split("Verification code: ")
                .nth(1)
                .unwrap()
                .lines()
                .next()
                .unwrap()
                .to_owned();
            assert_eq!(code.len(), 7);
            let submission = match case {
                Case::Wrong => {
                    let digit = if code.starts_with('0') { "1" } else { "0" };
                    format!("{digit}{}", &code[1..])
                }
                Case::Malformed => format!(" {code}"),
                _ => code,
            };
            entry.send(Ok(Zeroizing::new(submission))).unwrap();
        }
    }
}

async fn attempt(a: &Storage, b: &Storage, case: Case) {
    let id_a = Identity::load_or_create(a).unwrap();
    let id_b = Identity::load_or_create(b).unwrap();
    let bind = "127.0.0.1:0".parse().unwrap();
    let server = Endpoint::bind(bind, &id_a).unwrap();
    let client = Endpoint::bind(bind, &id_b).unwrap();
    let remote = Some((
        server.local_addr().unwrap(),
        Some(id_a.public_key().key_data().ed25519().unwrap().0),
    ));
    let (mut left, driver_a, signal_a) = terminal();
    let (right, driver_b, signal_b) = terminal();
    left.output.1 = Some(case);
    let outputs = [driver_a.output.clone(), driver_b.output.clone()];
    let (a_result, b_result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            async {
                let result = session(&server, a, None, left, signal_a).await;
                server.close().await;
                result
            },
            async {
                let result = session(&client, b, remote, right, signal_b).await;
                client.close().await;
                result
            },
            drive(driver_a, driver_b, case, &server)
        )
    })
    .await
    .unwrap();
    let success = matches!(case, Case::Success | Case::Trusted | Case::Asymmetric);
    if matches!(case, Case::WriteFailure | Case::FlushFailure) {
        assert!(
            a_result
                .as_ref()
                .unwrap_err()
                .to_string()
                .starts_with("code ")
        );
    }
    for (index, (result, output)) in [a_result, b_result].into_iter().zip(outputs).enumerate() {
        assert_eq!(result.is_ok(), success, "{result:?}");
        let text = output.0.borrow();
        assert_eq!(
            text.contains("Pairing successful."),
            success && case != Case::Trusted
        );
        assert_eq!(
            text.matches(AUTH).count(),
            usize::from(index == 0 && case != Case::Trusted)
        );
        assert!(!text.contains("Approve pairing?") && !text.contains("Authorize pairing?"));
        let waiting = "Waiting for peer authorization...";
        if case == Case::Trusted {
            assert!(!text.contains(waiting));
        }
        if success {
            assert_eq!(
                text.matches(waiting).count(),
                usize::from(case != Case::Trusted)
            );
            if index == 1 && case != Case::Trusted {
                assert!(text.find("Remote trust:").unwrap() < text.find(waiting).unwrap());
                assert!(text.find(waiting).unwrap() < text.find(CODE).unwrap());
            }
            assert_eq!(
                text.matches(CODE).count(),
                usize::from(index == 1 && case != Case::Trusted)
            );
        }
        assert_eq!(
            text.contains("already mutually trusted"),
            case == Case::Trusted
        );
        if case == Case::Trusted {
            assert!(!text.contains(CODE));
        }
    }
    for (storage, peer) in [(a, id_b.public_key()), (b, id_a.public_key())] {
        let status = TrustStore::open(storage).unwrap().status(peer).unwrap();
        assert_eq!(
            status,
            if success {
                TrustStatus::Trusted
            } else {
                TrustStatus::Unknown
            }
        );
    }
}

fn stores() -> (tempfile::TempDir, Storage, Storage) {
    let dir = tempfile::tempdir().unwrap();
    let a = Storage::open(dir.path().join("a")).unwrap();
    let b = Storage::open(dir.path().join("b")).unwrap();
    (dir, a, b)
}

#[tokio::test]
async fn pairing_and_reconnect() {
    let (_dir, a, b) = stores();
    attempt(&a, &b, Case::Success).await;
    let snapshot = || {
        [&a, &b].map(|storage| {
            ["trusted_keys", "revoked_keys"].map(|name| {
                let path = storage.root().join(name);
                path.exists().then(|| {
                    let metadata = path.metadata().unwrap();
                    (std::fs::read(path).unwrap(), metadata.modified().unwrap())
                })
            })
        })
    };
    let before = snapshot();
    attempt(&a, &b, Case::Trusted).await;
    assert_eq!(snapshot(), before);
}

#[tokio::test]
async fn asymmetric() {
    let (_dir, a, b) = stores();
    TrustStore::open(&a)
        .unwrap()
        .trust(Identity::load_or_create(&b).unwrap().public_key())
        .unwrap();
    attempt(&a, &b, Case::Asymmetric).await;
}

#[tokio::test]
async fn failures() {
    for case in [
        Case::Reject,
        Case::Cancel,
        Case::Eof,
        Case::Wrong,
        Case::Malformed,
        Case::WriteFailure,
        Case::FlushFailure,
    ] {
        let (_dir, a, b) = stores();
        attempt(&a, &b, case).await;
    }
}

#[tokio::test]
async fn interrupted_verification() {
    for case in [Case::CodeCancel, Case::CodeEof, Case::Disconnect] {
        let (_dir, a, b) = stores();
        attempt(&a, &b, case).await;
    }
}
