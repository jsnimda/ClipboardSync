//! A four-byte big-endian payload length followed by the payload.
//!
//! Cancellation or I/O failure may leave a partial frame on the stream.
//! Do not blindly retry on that stream. Malformed frames are not resynchronized.

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_size: usize,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    read_frame_with_deadline(reader, max_size, None).await
}

pub(crate) async fn read_frame_with_deadline<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_size: usize,
    deadline: Option<std::time::Duration>,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut header = [0; 4];
    if reader.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    let rest = read_remaining(reader, max_size, header);
    match deadline {
        Some(duration) => tokio::time::timeout(duration, rest)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "incomplete control frame"))?,
        None => rest.await,
    }
    .map(Some)
}

async fn read_remaining<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_size: usize,
    mut header: [u8; 4],
) -> io::Result<Zeroizing<Vec<u8>>> {
    reader.read_exact(&mut header[1..]).await?;
    let len =
        usize::try_from(u32::from_be_bytes(header)).map_err(|_| io::ErrorKind::InvalidData)?;
    if len == 0 || len > max_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid frame length",
        ));
    }

    let mut payload = Zeroizing::new(vec![0; len]);
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    max_size: usize,
) -> io::Result<()> {
    if payload.is_empty() || payload.len() > max_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid frame length",
        ));
    }
    let len = u32::try_from(payload.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(payload).await
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingReader;

    impl AsyncRead for FailingReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
        }
    }

    #[tokio::test]
    async fn binary_frames_at_limit_and_clean_eof() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &[0, 255, 128], 3).await.unwrap();
        write_frame(&mut wire, &[7], 3).await.unwrap();
        assert_eq!(wire, [0, 0, 0, 3, 0, 255, 128, 0, 0, 0, 1, 7]);

        let mut reader = wire.as_slice();
        assert_eq!(
            read_frame(&mut reader, 3).await.unwrap().as_deref(),
            Some(&vec![0, 255, 128])
        );
        assert_eq!(
            read_frame(&mut reader, 3).await.unwrap().as_deref(),
            Some(&vec![7])
        );
        assert_eq!(read_frame(&mut reader, 3).await.unwrap().as_deref(), None);
    }

    #[tokio::test]
    async fn fragmented_reads_and_partial_writes() {
        let (mut writer, mut reader) = tokio::io::duplex(1);
        let transfer = async {
            let (sent, received) = tokio::join!(
                write_frame(&mut writer, b"abc", 3),
                read_frame(&mut reader, 3)
            );
            sent.unwrap();
            assert_eq!(received.unwrap().unwrap().as_slice(), b"abc");
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), transfer)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn truncated_header_and_payload() {
        let wire = [0, 0, 0, 2, 1, 2];
        for end in 1..wire.len() {
            let error = read_frame(&mut &wire[..end], 2).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        }
    }

    #[tokio::test]
    async fn invalid_lengths_leave_payload_unread() {
        for len in [0_u32, 4, u32::MAX] {
            let header = len.to_be_bytes();
            let mut reader = header.as_slice().chain(&[42][..]);
            let error = read_frame(&mut reader, 3).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(reader.read_u8().await.unwrap(), 42);
        }
    }

    #[tokio::test]
    async fn invalid_payloads_write_nothing() {
        let mut wire = Vec::new();
        for payload in [b"".as_slice(), b"abcd"] {
            let error = write_frame(&mut wire, payload, 3).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(wire.is_empty());
        }
    }

    #[tokio::test]
    async fn propagates_io_errors() {
        let (mut writer, reader) = tokio::io::duplex(4);
        drop(reader);
        let error = write_frame(&mut writer, b"a", 1).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);

        let error = read_frame(&mut FailingReader, 1).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }
}
