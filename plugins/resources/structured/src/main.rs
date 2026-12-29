include!("../../worker.rs");

fn main() -> Result<(), String> {
    serve(
        &[".json", ".yaml", ".yml", ".toml", ".csv"],
        "{\"price\": 42}\n",
        ket_lang::resource_structured::structured_records,
    )
}
