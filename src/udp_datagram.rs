use std::{io, net::SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) const UDP_BUFFER_SIZE: usize = 65536;

pub(crate) struct UdpDatagramStream {
    inner: ipstack::IpStackUdpStream,
    mtu: u16,
}

impl UdpDatagramStream {
    pub(crate) fn new(inner: ipstack::IpStackUdpStream, mtu: u16) -> Self {
        Self { inner, mtu }
    }

    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }

    pub(crate) fn peer_addr(&self) -> SocketAddr {
        self.inner.peer_addr()
    }

    pub(crate) async fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buffer).await
    }

    pub(crate) async fn write_datagram(&mut self, datagram: &[u8]) -> io::Result<()> {
        let header_len = if self.local_addr().is_ipv4() { 28 } else { 48 };
        let max_payload = usize::from(self.mtu)
            .checked_sub(header_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "TUN MTU cannot fit IP and UDP headers"))?;
        if datagram.len() > max_payload {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "UDP datagram of {} bytes exceeds TUN payload limit of {max_payload} bytes",
                    datagram.len()
                ),
            ));
        }
        let written = self.inner.write(datagram).await?;
        if written != datagram.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "partial UDP datagram write"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::sync::mpsc;

    fn stream(mtu: u16, ipv6: bool, initial: Vec<u8>) -> (UdpDatagramStream, impl FnMut() -> Option<Vec<u8>>) {
        let (sender, mut packets) = mpsc::unbounded_channel();
        let (source, destination) = if ipv6 {
            ("[2001:db8::1]:12345", "[2001:db8::2]:54321")
        } else {
            ("192.0.2.1:12345", "192.0.2.2:54321")
        };
        let inner = ipstack::IpStackUdpStream::new(
            source.parse().unwrap(),
            destination.parse().unwrap(),
            initial,
            sender,
            mtu,
            Duration::from_secs(1),
            None,
        );
        (UdpDatagramStream::new(inner, mtu), move || {
            packets.try_recv().ok().map(|packet| packet.to_bytes().unwrap())
        })
    }

    #[tokio::test]
    async fn oversized_response_is_rejected_before_emitting_any_packet() {
        for ipv6 in [false, true] {
            let (mut stream, mut packets) = stream(1500, ipv6, Vec::new());
            let error = stream.write_datagram(&vec![42; 2000]).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(packets().is_none());
            stream.write_datagram(b"still usable").await.unwrap();
            let bytes = packets().unwrap();
            assert!(bytes.ends_with(b"still usable"));
            assert!(packets().is_none());
        }
    }

    #[tokio::test]
    async fn mtu_boundary_preserves_the_complete_datagram() {
        for mtu in [1500, 9000, u16::MAX] {
            for ipv6 in [false, true] {
                let (mut stream, mut packets) = stream(mtu, ipv6, Vec::new());
                let header_len = if ipv6 { 48 } else { 28 };
                let payload: Vec<u8> = (0..usize::from(mtu) - header_len).map(|index| (index % 251) as u8).collect();
                stream.write_datagram(&payload).await.unwrap();
                let packet = packets().unwrap();
                assert_eq!(&packet[header_len..], payload);
                assert_eq!(packet.len(), usize::from(mtu));
                assert!(packets().is_none());
                assert!(stream.write_datagram(&vec![0; payload.len() + 1]).await.is_err());
                assert!(packets().is_none());
            }
        }
    }

    #[tokio::test]
    async fn large_inbound_datagram_is_not_truncated_by_the_receive_buffer() {
        let payload: Vec<u8> = (0..8000).map(|index| (index % 251) as u8).collect();
        let (mut stream, _packets) = stream(9000, false, payload.clone());
        let mut buffer = vec![0; UDP_BUFFER_SIZE];
        let received = stream.read(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..received], payload);
    }
}
