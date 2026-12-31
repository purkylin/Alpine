use rquickjs::{Context, Runtime};
use serde_json::Value;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

static SLOT: Semaphore = Semaphore::const_new(1);
const HEAP: usize = 8 * 1024 * 1024;

// Own the permit on the worker, even if the flow is cancelled.
pub async fn run(source: String, request: Value, response: Value, arguments: Value) -> Option<Value> {
    let permit = tokio::time::timeout(Duration::from_secs(3), SLOT.acquire())
        .await
        .ok()?
        .ok()?;
    tokio::task::spawn_blocking(move || {
        let _guard = permit;
        execute(&source, request, response, arguments, Duration::from_secs(3))
    })
    .await
    .ok()
    .flatten()
}

fn execute(source: &str, request: Value, response: Value, arguments: Value, limit: Duration) -> Option<Value> {
    let rt = Runtime::new().ok()?;
    rt.set_memory_limit(HEAP);
    rt.set_max_stack_size(384 * 1024);
    let end = Instant::now() + limit;
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= end)));
    let context = Context::full(&rt).ok()?;
    context.with(|ctx| {
        let globals = ctx.globals();
        globals.set("$argument", ctx.json_parse(arguments.to_string()).ok()?).ok()?;
        globals
            .set("$request", ctx.json_parse(request.to_string()).ok()?)
            .ok()?;
        globals
            .set("$response", ctx.json_parse(response.to_string()).ok()?)
            .ok()?;
        ctx.eval::<(), _>(
            "let __result; function $done(value={}) { if (__result===undefined) __result=value; }",
        )
        .ok()?;
        ctx.eval::<(), _>(source).ok()?;
        let result = ctx.eval::<String, _>("JSON.stringify(__result)").ok()?;
        if result.len() > super::BODY_LIMIT * 2 || Instant::now() >= end {
            return None;
        }
        serde_json::from_str(&result).ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn isolation_and_limits() {
        let test = |code: &str| {
            execute(
                code,
                json!({"url":"http://test/"}),
                Value::Null,
                Value::Null,
                Duration::from_millis(120),
            )
        };
        assert_eq!(
            test("$done({body:$request.url})").unwrap()["body"],
            "http://test/"
        );
        for code in [
            "while(true){}",
            "throw Error()",
            "$done({body:'x'.repeat(12000000)})",
            "$done({body:new ArrayBuffer(12000000)})",
        ] {
            assert!(test(code).is_none());
        }
        assert_eq!(test("$done({body:'ok'})").unwrap()["body"], "ok");
    }
}
