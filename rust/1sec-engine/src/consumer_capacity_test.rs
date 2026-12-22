//! Explicit integration test against an empty disposable local broker.
//! The command harness owns the broker and passes only its loopback port.
use super::*;

#[test]
#[ignore = "requires the isolated fixture broker"]
fn slow_worker_keeps_undispatched_events_on_the_broker() {
    let port: u16 = std::env::var("ONESEC_TEST_BROKER_PORT")
        .expect("a disposable loopback broker is required")
        .parse()
        .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    rt.block_on(async {
        for (batch, workers) in [(100, 1), (1, 2), (2, 3)] {
            tokio::time::timeout(Duration::from_secs(8), exercise(port, batch, workers))
                .await
                .expect("broker fixture exceeded its deadline")
                .unwrap();
        }
    });
}

async fn exercise(port: u16, batch: usize, workers: usize) -> Result<()> {
    let subject = format!("fixture.sample.{batch}.{workers}");
    let client = async_nats::connect(format!("127.0.0.1:{port}")).await?;
    let js = jetstream::new(client.clone());
    let stream = js
        .create_stream(jetstream::stream::Config {
            name: format!("ONESEC_TEST_BROKER_{batch}_{workers}"),
            subjects: vec![subject.clone()],
            storage: jetstream::stream::StorageType::Memory,
            ..Default::default()
        })
        .await?;
    let mut observer: PullConsumer = stream
        .create_consumer(jetstream::consumer::pull::Config {
            durable_name: Some("sample".into()),
            ack_policy: jetstream::consumer::AckPolicy::Explicit,
            ack_wait: Duration::from_secs(15),
            ..Default::default()
        })
        .await?;
    for i in 0..6 {
        let data = serde_json::to_vec(&serde_json::json!({
            "id": format!("sample-{i}"), "module":"calendar",
            "source":"schedule", "type":"calendar_update",
            "timestamp":"2026-01-01T10:00:00Z", "severity":"INFO",
            "details": {"message":"team meeting"}
        }))?;
        serde_json::from_slice::<SecurityEvent>(&data)?;
        js.publish(subject.clone(), data.into()).await?.await?;
    }
    let matcher = Arc::new(PatternMatcher::new(&[], 0.0, true));
    // Occupy the sole blocking thread before process_message can scan. The
    // broker and cooperative tasks remain live. A dropped sender also unblocks.
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let (started, ready) = tokio::sync::oneshot::channel();
    let gate = tokio::task::spawn_blocking(move || {
        let _ = started.send(());
        let _ = wait.recv_timeout(Duration::from_secs(15));
    });
    ready.await?;
    let (stop, rx) = watch::channel(false);
    let worker = tokio::spawn(run_consumer(
        stream.get_consumer("sample").await.unwrap(),
        js.clone(),
        matcher.clone(),
        rx,
        batch,
        workers,
    ));
    while observer.info().await?.num_ack_pending < workers {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let held = observer.info().await?;
    assert_eq!(
        held.num_ack_pending, workers,
        "more deliveries than worker slots"
    );
    assert_eq!(held.num_pending, 6 - workers as u64);
    stop.send_replace(true);
    release.send(())?;
    gate.await?;
    worker.await??;
    client.flush().await?;
    // A client flush is not a JetStream acknowledgement barrier. Check the
    // broker after it processes the receipts, before starting any new worker.
    // The outer deadline is shorter than ack_wait, so redelivery cannot pass.
    loop {
        let drained = observer.info().await?;
        assert_eq!(drained.num_pending, 6 - workers as u64);
        assert_eq!(drained.num_redelivered, 0);
        assert_eq!(drained.delivered.consumer_sequence, workers as u64);
        if drained.num_ack_pending == 0 {
            assert_eq!(drained.ack_floor.consumer_sequence, workers as u64);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let (stop, rx) = watch::channel(false);
    let worker = tokio::spawn(run_consumer(
        stream.get_consumer("sample").await.unwrap(),
        js,
        matcher,
        rx,
        100,
        2,
    ));
    loop {
        let state = observer.info().await?;
        if state.num_pending == 0 && state.num_ack_pending == 0 {
            assert_eq!(state.ack_floor.consumer_sequence, 6);
            assert_eq!(state.num_redelivered, 0);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    stop.send_replace(true);
    worker.await??;
    Ok(())
}
