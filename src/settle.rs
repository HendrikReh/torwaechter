//! Wait for selective tunnels to finish before asking a client to quit.
//! This is an observation only. No stream is touched by the waiter.
use std::{io, time::Duration};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::watch,
    time::{Instant, sleep, timeout},
};

#[derive(Clone)]
pub struct Tracker(watch::Sender<usize>);

pub struct Active(watch::Sender<usize>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

impl Tracker {
    pub fn start(budget: Duration) -> io::Result<Self> {
        let mut requests = signal(SignalKind::user_defined1())?;
        let (tx, mut rx) = watch::channel(0);
        tokio::spawn(async move {
            while requests.recv().await.is_some() {
                let initial = *rx.borrow_and_update();
                let start = Instant::now();
                let quiet = matches!(timeout(budget, quiet_period(&mut rx)).await, Ok(Ok(())));
                let remaining = *rx.borrow();
                println!(
                    "{}",
                    serde_json::json!({"settle":{
                        "initial":initial, "remaining":remaining, "quiet":quiet && remaining==0,
                        "elapsed_ms":start.elapsed().as_millis()
                    }})
                );
            }
        });
        Ok(Self(tx))
    }

    pub fn enter(&self) -> Active {
        self.0.send_modify(|n| *n += 1);
        Active(self.0.clone())
    }
}

// A burst may briefly cross zero. Restart the quiet period even when a
// complete open/close pair occurred between polls (watch version changed).
async fn quiet_period(rx: &mut watch::Receiver<usize>) -> Result<(), watch::error::RecvError> {
    loop {
        let open = *rx.borrow_and_update();
        if open > 0 {
            rx.changed().await?;
        } else {
            tokio::select! {
                biased;
                result=rx.changed()=>result?,
                _=sleep(Duration::from_secs(1))=>return Ok(()),
            }
        }
    }
}
