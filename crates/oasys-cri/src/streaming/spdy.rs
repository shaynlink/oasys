//! SPDY/3.1 minimal côté serveur, tel que l'utilisent `kubectl`/`crictl` via le kubelet
//! (`k8s.io/apimachinery/pkg/util/httpstream/spdy`) : flux ouverts par le client,
//! réponses `SYN_REPLY` automatiques, en-têtes compressés zlib avec le dictionnaire SPDY/3.

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress};
use std::collections::HashMap;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// Dictionnaire zlib des en-têtes SPDY/3 (spécification SPDY/3, section 2.6.10.1).
const DICTIONARY: &[u8] = include_bytes!("spdy3_dictionary.bin");
const VERSION: u16 = 3;
const FLAG_FIN: u8 = 0x01;
const MAX_DATA: usize = 32 * 1024;

const TYPE_SYN_STREAM: u16 = 1;
const TYPE_SYN_REPLY: u16 = 2;
const TYPE_RST_STREAM: u16 = 3;
const TYPE_SETTINGS: u16 = 4;
const TYPE_PING: u16 = 6;
const TYPE_GOAWAY: u16 = 7;
const TYPE_HEADERS: u16 = 8;
const TYPE_WINDOW_UPDATE: u16 = 9;

pub type Headers = Vec<(String, String)>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    SynStream {
        stream_id: u32,
        fin: bool,
        headers: Headers,
    },
    SynReply {
        stream_id: u32,
        fin: bool,
        headers: Headers,
    },
    RstStream {
        stream_id: u32,
        status: u32,
    },
    Settings,
    Ping(u32),
    GoAway {
        last_stream_id: u32,
        status: u32,
    },
    Headers {
        stream_id: u32,
        headers: Headers,
    },
    WindowUpdate {
        stream_id: u32,
        delta: u32,
    },
    Data {
        stream_id: u32,
        fin: bool,
        data: Vec<u8>,
    },
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Compression des blocs d'en-têtes (un contexte zlib par sens et par connexion).
pub struct HeaderEncoder(Compress);

impl HeaderEncoder {
    pub fn new() -> io::Result<Self> {
        let mut compress = Compress::new(Compression::default(), true);
        compress
            .set_dictionary(DICTIONARY)
            .map_err(|e| invalid(e.to_string()))?;
        Ok(Self(compress))
    }

    pub fn encode(&mut self, headers: &Headers) -> io::Result<Vec<u8>> {
        let mut raw = Vec::new();
        raw.extend((headers.len() as u32).to_be_bytes());
        for (name, value) in headers {
            let name = name.to_ascii_lowercase();
            raw.extend((name.len() as u32).to_be_bytes());
            raw.extend(name.as_bytes());
            raw.extend((value.len() as u32).to_be_bytes());
            raw.extend(value.as_bytes());
        }
        let mut out = Vec::with_capacity(raw.len() + 64);
        let mut input = raw.as_slice();
        loop {
            out.reserve(256);
            let before = self.0.total_in();
            self.0
                .compress_vec(input, &mut out, FlushCompress::Sync)
                .map_err(|e| invalid(e.to_string()))?;
            input = &input[(self.0.total_in() - before) as usize..];
            if input.is_empty() && out.len() < out.capacity() {
                return Ok(out);
            }
        }
    }
}

pub struct HeaderDecoder(Decompress);

impl Default for HeaderDecoder {
    fn default() -> Self {
        Self(Decompress::new(true))
    }
}

impl HeaderDecoder {
    pub fn decode(&mut self, block: &[u8]) -> io::Result<Headers> {
        let mut raw = Vec::with_capacity(block.len() * 4 + 64);
        let mut input = block;
        loop {
            raw.reserve(1024);
            let before_in = self.0.total_in();
            let before_out = self.0.total_out();
            let result = self
                .0
                .decompress_vec(input, &mut raw, FlushDecompress::Sync);
            input = &input[(self.0.total_in() - before_in) as usize..];
            match result {
                Err(e) if e.needs_dictionary().is_some() => {
                    self.0
                        .set_dictionary(DICTIONARY)
                        .map_err(|e| invalid(e.to_string()))?;
                }
                Err(e) => return Err(invalid(e.to_string())),
                Ok(_) => {
                    let produced = self.0.total_out() - before_out;
                    if input.is_empty() && raw.len() < raw.capacity() {
                        break;
                    }
                    if produced == 0 && self.0.total_in() == before_in {
                        break;
                    }
                }
            }
        }
        parse_header_block(&raw)
    }
}

fn parse_header_block(raw: &[u8]) -> io::Result<Headers> {
    let mut cursor = raw;
    let mut take = |n: usize| -> io::Result<&[u8]> {
        if cursor.len() < n {
            return Err(invalid("bloc d'en-têtes SPDY tronqué"));
        }
        let (head, rest) = cursor.split_at(n);
        cursor = rest;
        Ok(head)
    };
    let read_u32 =
        |bytes: &[u8]| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let count = read_u32(take(4)?);
    let mut headers = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let name_len = read_u32(take(4)?);
        let name = String::from_utf8_lossy(take(name_len)?).into_owned();
        let value_len = read_u32(take(4)?);
        let value = String::from_utf8_lossy(take(value_len)?).into_owned();
        headers.push((name, value));
    }
    Ok(headers)
}

fn control(kind: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend((0x8000 | VERSION).to_be_bytes());
    out.extend(kind.to_be_bytes());
    out.push(flags);
    out.extend(&(payload.len() as u32).to_be_bytes()[1..]);
    out.extend(payload);
    out
}

pub fn encode_frame(frame: &Frame, encoder: &mut HeaderEncoder) -> io::Result<Vec<u8>> {
    let fin = |f: bool| if f { FLAG_FIN } else { 0 };
    Ok(match frame {
        Frame::SynStream {
            stream_id,
            fin: f,
            headers,
        } => {
            let mut payload = Vec::new();
            payload.extend(stream_id.to_be_bytes());
            payload.extend(0u32.to_be_bytes());
            payload.extend([0, 0]);
            payload.extend(encoder.encode(headers)?);
            control(TYPE_SYN_STREAM, fin(*f), &payload)
        }
        Frame::SynReply {
            stream_id,
            fin: f,
            headers,
        } => {
            let mut payload = stream_id.to_be_bytes().to_vec();
            payload.extend(encoder.encode(headers)?);
            control(TYPE_SYN_REPLY, fin(*f), &payload)
        }
        Frame::Headers { stream_id, headers } => {
            let mut payload = stream_id.to_be_bytes().to_vec();
            payload.extend(encoder.encode(headers)?);
            control(TYPE_HEADERS, 0, &payload)
        }
        Frame::RstStream { stream_id, status } => control(
            TYPE_RST_STREAM,
            0,
            &[stream_id.to_be_bytes(), status.to_be_bytes()].concat(),
        ),
        Frame::Settings => control(TYPE_SETTINGS, 0, &0u32.to_be_bytes()),
        Frame::Ping(id) => control(TYPE_PING, 0, &id.to_be_bytes()),
        Frame::GoAway {
            last_stream_id,
            status,
        } => control(
            TYPE_GOAWAY,
            0,
            &[last_stream_id.to_be_bytes(), status.to_be_bytes()].concat(),
        ),
        Frame::WindowUpdate { stream_id, delta } => control(
            TYPE_WINDOW_UPDATE,
            0,
            &[stream_id.to_be_bytes(), delta.to_be_bytes()].concat(),
        ),
        Frame::Data {
            stream_id,
            fin: f,
            data,
        } => {
            let mut out = Vec::with_capacity(8 + data.len());
            out.extend((stream_id & 0x7fff_ffff).to_be_bytes());
            out.push(fin(*f));
            out.extend(&(data.len() as u32).to_be_bytes()[1..]);
            out.extend(data);
            out
        }
    })
}

fn word(bytes: &[u8], at: usize) -> io::Result<u32> {
    bytes
        .get(at..at + 4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| invalid("trame SPDY trop courte"))
}

/// Lit une trame ; `None` en fin de connexion.
pub async fn read_frame(
    reader: &mut (impl AsyncRead + Unpin),
    decoder: &mut HeaderDecoder,
) -> io::Result<Option<Frame>> {
    let mut head = [0u8; 8];
    match reader.read_exact(&mut head).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let flags = head[4];
    let length = u32::from_be_bytes([0, head[5], head[6], head[7]]) as usize;
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload).await?;
    let fin = flags & FLAG_FIN != 0;
    if head[0] & 0x80 == 0 {
        let stream_id = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) & 0x7fff_ffff;
        return Ok(Some(Frame::Data {
            stream_id,
            fin,
            data: payload,
        }));
    }
    let version = u16::from_be_bytes([head[0] & 0x7f, head[1]]);
    if version != VERSION {
        return Err(invalid(format!(
            "version SPDY {version} non prise en charge"
        )));
    }
    let kind = u16::from_be_bytes([head[2], head[3]]);
    let id = |at| word(&payload, at).map(|v| v & 0x7fff_ffff);
    Ok(Some(match kind {
        TYPE_SYN_STREAM => Frame::SynStream {
            stream_id: id(0)?,
            fin,
            headers: decoder.decode(
                payload
                    .get(10..)
                    .ok_or_else(|| invalid("SYN_STREAM tronqué"))?,
            )?,
        },
        TYPE_SYN_REPLY => Frame::SynReply {
            stream_id: id(0)?,
            fin,
            headers: decoder.decode(
                payload
                    .get(4..)
                    .ok_or_else(|| invalid("SYN_REPLY tronqué"))?,
            )?,
        },
        TYPE_HEADERS => Frame::Headers {
            stream_id: id(0)?,
            headers: decoder.decode(payload.get(4..).ok_or_else(|| invalid("HEADERS tronqué"))?)?,
        },
        TYPE_RST_STREAM => Frame::RstStream {
            stream_id: id(0)?,
            status: word(&payload, 4)?,
        },
        TYPE_SETTINGS => Frame::Settings,
        TYPE_PING => Frame::Ping(word(&payload, 0)?),
        TYPE_GOAWAY => Frame::GoAway {
            last_stream_id: id(0)?,
            status: word(&payload, 4)?,
        },
        TYPE_WINDOW_UPDATE => Frame::WindowUpdate {
            stream_id: id(0)?,
            delta: word(&payload, 4)?,
        },
        other => return Err(invalid(format!("type de trame SPDY {other} inconnu"))),
    }))
}

/// Flux ouvert par le client. `data` se ferme à la réception de FIN (ou RST).
pub struct IncomingStream {
    pub id: u32,
    pub headers: Headers,
    pub data: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl IncomingStream {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

enum Outgoing {
    Frame(Frame),
    Close,
}

/// Écriture vers le client (clonable).
#[derive(Clone)]
pub struct SpdyWriter(mpsc::UnboundedSender<Outgoing>);

impl SpdyWriter {
    pub fn data(&self, stream_id: u32, data: &[u8]) {
        for chunk in data.chunks(MAX_DATA) {
            let _ = self.0.send(Outgoing::Frame(Frame::Data {
                stream_id,
                fin: false,
                data: chunk.to_vec(),
            }));
        }
    }

    pub fn finish(&self, stream_id: u32) {
        let _ = self.0.send(Outgoing::Frame(Frame::Data {
            stream_id,
            fin: true,
            data: vec![],
        }));
    }

    /// Vide la file puis ferme la connexion.
    pub fn close(&self) {
        let _ = self.0.send(Outgoing::Close);
    }
}

/// Démarre les tâches de lecture et d'écriture ; renvoie les flux entrants et l'écrivain.
pub fn serve<IO>(io: IO) -> (mpsc::UnboundedReceiver<IncomingStream>, SpdyWriter)
where
    IO: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(io);
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Outgoing>();
    let (streams_tx, streams_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let Ok(mut encoder) = HeaderEncoder::new() else {
            return;
        };
        while let Some(message) = out_rx.recv().await {
            let Outgoing::Frame(frame) = message else {
                break;
            };
            let Ok(bytes) = encode_frame(&frame, &mut encoder) else {
                break;
            };
            if writer.write_all(&bytes).await.is_err() {
                break;
            }
            if out_rx.is_empty() && writer.flush().await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });
    let out = SpdyWriter(out_tx);
    let replies = out.clone();
    tokio::spawn(async move {
        let mut decoder = HeaderDecoder::default();
        let mut open: HashMap<u32, mpsc::UnboundedSender<Vec<u8>>> = HashMap::new();
        let send = |frame| replies.0.send(Outgoing::Frame(frame)).is_ok();
        while let Ok(Some(frame)) = read_frame(&mut reader, &mut decoder).await {
            match frame {
                Frame::SynStream {
                    stream_id,
                    fin,
                    headers,
                } => {
                    let (tx, rx) = mpsc::unbounded_channel();
                    if !fin {
                        open.insert(stream_id, tx);
                    }
                    send(Frame::SynReply {
                        stream_id,
                        fin: false,
                        headers: vec![],
                    });
                    if streams_tx
                        .send(IncomingStream {
                            id: stream_id,
                            headers,
                            data: rx,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                Frame::Data {
                    stream_id,
                    fin,
                    data,
                } => {
                    if !data.is_empty() {
                        let delta = data.len() as u32;
                        send(Frame::WindowUpdate { stream_id, delta });
                        send(Frame::WindowUpdate {
                            stream_id: 0,
                            delta,
                        });
                        if let Some(tx) = open.get(&stream_id) {
                            let _ = tx.send(data);
                        }
                    }
                    if fin {
                        open.remove(&stream_id);
                    }
                }
                Frame::RstStream { stream_id, .. } => {
                    open.remove(&stream_id);
                }
                Frame::Ping(id) => {
                    send(Frame::Ping(id));
                }
                Frame::GoAway { .. } => break,
                Frame::Settings
                | Frame::SynReply { .. }
                | Frame::Headers { .. }
                | Frame::WindowUpdate { .. } => {}
            }
        }
    });
    (streams_rx, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_blocks_roundtrip_across_a_shared_zlib_context() {
        let mut encoder = HeaderEncoder::new().expect("encoder");
        let mut decoder = HeaderDecoder::default();
        let first: Headers = vec![
            ("streamType".into(), "error".into()),
            ("port".into(), "8080".into()),
        ];
        let second: Headers = vec![
            ("streamtype".into(), "data".into()),
            ("requestid".into(), "0".into()),
        ];
        let a = encoder.encode(&first).expect("encode");
        let b = encoder.encode(&second).expect("encode");
        let decoded = decoder.decode(&a).expect("decode a");
        assert_eq!(
            decoded[0],
            ("streamtype".to_string(), "error".to_string()),
            "noms en minuscules"
        );
        assert_eq!(decoder.decode(&b).expect("decode b"), second);
    }

    #[tokio::test]
    async fn frames_roundtrip() {
        let frames = vec![
            Frame::SynStream {
                stream_id: 1,
                fin: false,
                headers: vec![("streamtype".into(), "stdin".into())],
            },
            Frame::Data {
                stream_id: 1,
                fin: true,
                data: b"hello".to_vec(),
            },
            Frame::Ping(7),
            Frame::WindowUpdate {
                stream_id: 0,
                delta: 5,
            },
            Frame::RstStream {
                stream_id: 3,
                status: 5,
            },
            Frame::GoAway {
                last_stream_id: 3,
                status: 0,
            },
        ];
        let mut encoder = HeaderEncoder::new().expect("encoder");
        let mut bytes = Vec::new();
        for frame in &frames {
            bytes.extend(encode_frame(frame, &mut encoder).expect("encode"));
        }
        let mut reader = bytes.as_slice();
        let mut decoder = HeaderDecoder::default();
        let mut decoded = Vec::new();
        while let Some(frame) = read_frame(&mut reader, &mut decoder).await.expect("read") {
            decoded.push(frame);
        }
        assert_eq!(decoded, frames);
    }

    #[tokio::test]
    async fn server_replies_to_new_streams_and_delivers_data() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (mut streams, writer) = serve(server);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let mut encoder = HeaderEncoder::new().expect("encoder");
        let syn = Frame::SynStream {
            stream_id: 1,
            fin: false,
            headers: vec![("streamType".into(), "stdin".into())],
        };
        client_write
            .write_all(&encode_frame(&syn, &mut encoder).expect("syn"))
            .await
            .expect("write");
        client_write
            .write_all(
                &encode_frame(
                    &Frame::Data {
                        stream_id: 1,
                        fin: true,
                        data: b"ls\n".to_vec(),
                    },
                    &mut encoder,
                )
                .expect("data"),
            )
            .await
            .expect("write");
        let mut stream = streams.recv().await.expect("stream");
        assert_eq!(stream.header("streamtype"), Some("stdin"));
        assert_eq!(stream.data.recv().await.as_deref(), Some(&b"ls\n"[..]));
        assert_eq!(stream.data.recv().await, None, "FIN ferme le flux");
        writer.data(1, b"out");
        writer.close();
        let mut decoder = HeaderDecoder::default();
        let mut seen = Vec::new();
        while let Some(frame) = read_frame(&mut client_read, &mut decoder)
            .await
            .expect("read")
        {
            seen.push(frame);
        }
        assert!(matches!(&seen[0], Frame::SynReply { stream_id: 1, .. }));
        assert!(seen.contains(&Frame::Data {
            stream_id: 1,
            fin: false,
            data: b"out".to_vec()
        }));
    }
}
