include!("../../worker.rs");

fn main() -> Result<(), String> {
    serve(
        &[".md", ".mdx", ".txt"],
        "# Guide\r\n\r\nBody\r\n",
        |path, text, _| ket_lang::resource_markdown::prose_records(path, text),
    )
}
