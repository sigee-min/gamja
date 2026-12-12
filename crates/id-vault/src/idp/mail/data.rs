use tokio::io::{AsyncWrite, AsyncWriteExt, BufWriter};

use super::MailMessage;

pub(super) async fn write_data(
    writer: &mut (impl AsyncWrite + Unpin),
    msg: &MailMessage,
) -> std::io::Result<()> {
    let mut out = BufWriter::new(writer);
    let headers = format!(
        "From: <{}>\r\nTo: <{}>\r\nSubject: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n",
        msg.from, msg.to, msg.subject
    );
    out.write_all(headers.as_bytes()).await?;

    // Treat CRLF as one separator and retain empty lines, including the last.
    let mut body = msg.text_body.as_str();
    loop {
        let end = body.find(['\r', '\n']).unwrap_or(body.len());
        let (line, rest) = body.split_at(end);
        if line.starts_with('.') {
            out.write_all(b".").await?;
        }
        out.write_all(line.as_bytes()).await?;
        out.write_all(b"\r\n").await?;
        if rest.is_empty() {
            break;
        }
        body = rest.strip_prefix("\r\n").unwrap_or(&rest[1..]);
    }
    out.write_all(b".\r\n").await?;
    out.flush().await
}
