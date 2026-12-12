//! Services log to standard error, collected by systemd or the container.
//! Under launchd the daemon writes complete records to the system log.

#[cfg(target_os = "macos")]
use std::io::IsTerminal as _;

pub(crate) fn init() {
    let builder =
        tracing_subscriber::fmt().with_max_level(tracing_subscriber::filter::LevelFilter::INFO);
    #[cfg(target_os = "macos")]
    if !std::io::stderr().is_terminal() {
        builder
            .without_time()
            .with_writer(syslog::Syslog(std::sync::Arc::new(
                nett_mesh::macos::SystemLog::open(),
            )))
            .init();
        return;
    }
    builder.with_writer(std::io::stderr).init();
}

#[cfg(target_os = "macos")]
mod syslog {
    use std::sync::Arc;

    use nett_mesh::macos::SystemLog;
    use tracing_subscriber::fmt::MakeWriter;

    /// One writer per log record; when dropped, it is written out as one system log entry.
    pub struct Syslog(pub Arc<SystemLog>);

    pub struct Line {
        log: Arc<SystemLog>,
        level: tracing::Level,
        buf: Vec<u8>,
    }

    impl std::io::Write for Line {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.buf.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Drop for Line {
        fn drop(&mut self) {
            if !self.buf.is_empty() {
                self.log
                    .write(self.level, &String::from_utf8_lossy(&self.buf));
            }
        }
    }

    impl<'a> MakeWriter<'a> for Syslog {
        type Writer = Line;

        fn make_writer(&'a self) -> Line {
            Line {
                log: Arc::clone(&self.0),
                level: tracing::Level::INFO,
                buf: Vec::new(),
            }
        }

        fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Line {
            Line {
                log: Arc::clone(&self.0),
                level: *meta.level(),
                buf: Vec::new(),
            }
        }
    }
}
