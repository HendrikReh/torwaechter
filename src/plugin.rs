use anyhow::{Result, ensure};
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimitsBuilder};

/// No imports, WASI, filesystem or sockets. Only numeric summaries cross the ABI.
pub fn run(db: &crate::store::Store, path: &std::path::Path, session: &str) -> Result<()> {
    ensure!(
        path.is_file() && path.metadata()?.len() <= 1024 * 1024,
        "expected a Wasm binary under 1 MiB"
    );
    let mut cfg = Config::default();
    cfg.consume_fuel(true);
    let engine = Engine::new(&cfg);
    let module = Module::new(&engine, &std::fs::read(path)?)?;
    ensure!(module.imports().next().is_none(), "guest imports forbidden");
    let limits = StoreLimitsBuilder::new()
        .memory_size(4 * 1024 * 1024)
        .memories(1)
        .tables(1)
        .table_elements(1024)
        .instances(1)
        .build();
    let mut store = Store::new(&engine, limits);
    store.limiter(|s| s);
    store.set_fuel(100_000)?;
    let instance = Linker::new(&engine)
        .instantiate(&mut store, &module)?
        .start(&mut store)?;
    let analyze = instance.get_typed_func::<(i32, i64, i64, i32), i32>(&store, "analyze")?;
    db.visit(Some(session), 10000, |r| {
        store.set_fuel(50_000)?;
        let score = analyze.call(
            &mut store,
            (
                r.status.into(),
                r.request.bytes as i64,
                r.response.bytes as i64,
                r.query.len() as i32,
            ),
        )?;
        println!("{}", serde_json::json!({"time":r.time,"score":score}));
        Ok(())
    })
}
