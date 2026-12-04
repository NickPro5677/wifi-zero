//! Últimas líneas del proceso, para la vista Sistema sin depender del archivo.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use tracing::field::{Field, Visit};
use tracing::Subscriber;
use tracing_subscriber::layer::Context;
use tracing_subscriber::Layer;

#[derive(Clone)]
pub struct LogBuf {
    lines: Arc<Mutex<VecDeque<String>>>,
}

impl LogBuf {
    pub fn new() -> Self {
        Self {
            lines: Arc::new(Mutex::new(VecDeque::with_capacity(400))),
        }
    }

    pub fn push(&self, line: String) {
        let mut q = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= 400 {
            q.pop_front();
        }
        q.push_back(line);
    }

    pub fn tail(&self, n: usize) -> Vec<String> {
        let q = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        let n = n.max(1);
        q.iter()
            .rev()
            .take(n)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }

    pub fn layer(&self) -> MemLayer {
        MemLayer { buf: self.clone() }
    }
}

pub struct MemLayer {
    buf: LogBuf,
}

impl<S> Layer<S> for MemLayer
where
    S: Subscriber,
{
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let mut msg = format!("{} {}", event.metadata().level(), event.metadata().target());
        event.record(&mut MsgVisit(&mut msg));
        self.buf.push(msg);
    }
}

struct MsgVisit<'a>(&'a mut String);

impl Visit for MsgVisit<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let _ = std::fmt::Write::write_fmt(self.0, format_args!(" {}={:?}", field.name(), value));
    }
}
