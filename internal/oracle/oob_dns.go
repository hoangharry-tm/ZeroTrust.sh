package oracle

import (
	"encoding/binary"
	"net"
	"strings"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// serveDNS reads UDP DNS queries and records a hit when a query name contains a
// token the listener issued. Observing the query is itself the out-of-band
// signal (the target's resolver sent it), so a best-effort empty reply is enough
// to satisfy the resolver. It returns when the socket is closed.
func (l *Listener) serveDNS(conn *net.UDPConn) {
	buf := make([]byte, 512)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return // socket closed
		}
		msg := make([]byte, n)
		copy(msg, buf[:n])

		name := dnsQuestionName(msg)
		for _, label := range strings.Split(name, ".") {
			token := strings.ToLower(label)
			if l.isRegistered(token) {
				l.record(token, core.OOBHit{
					Token:    token,
					Time:     time.Now().UTC(),
					Protocol: "dns",
					Detail:   "A? " + name + " from " + addr.IP.String(),
				}, addr.IP.String())
				break
			}
		}

		if reply := dnsEmptyReply(msg); reply != nil {
			_, _ = conn.WriteToUDP(reply, addr)
		}
	}
}

// dnsQuestionName parses the first question's QNAME from a DNS query message and
// returns it as a lower-cased dotted name. It rejects compression pointers
// (never valid in a question) and malformed input by returning "".
func dnsQuestionName(msg []byte) string {
	const headerLen = 12
	if len(msg) < headerLen {
		return ""
	}
	if qd := binary.BigEndian.Uint16(msg[4:6]); qd < 1 {
		return ""
	}
	var labels []string
	off := headerLen
	for off < len(msg) {
		n := int(msg[off])
		off++
		if n == 0 {
			break
		}
		if n&0xC0 != 0 { // compression pointer: not expected in a question
			return ""
		}
		if off+n > len(msg) {
			return ""
		}
		labels = append(labels, strings.ToLower(string(msg[off:off+n])))
		off += n
	}
	return strings.Join(labels, ".")
}

// dnsEmptyReply builds a minimal NOERROR response for a query: the header flags
// are flipped to a response and the question is echoed with zero answers. Nil if
// the query is too short to echo a header.
func dnsEmptyReply(query []byte) []byte {
	const headerLen = 12
	if len(query) < headerLen {
		return nil
	}
	reply := make([]byte, len(query))
	copy(reply, query)
	// QR=1 (response), RD copied from query, RA=1; opcode/RCODE left at 0.
	reply[2] = 0x80 | (query[2] & 0x01)
	reply[3] = 0x80
	// ANCOUNT/NSCOUNT/ARCOUNT = 0; QDCOUNT is echoed from the query.
	binary.BigEndian.PutUint16(reply[6:8], 0)
	binary.BigEndian.PutUint16(reply[8:10], 0)
	binary.BigEndian.PutUint16(reply[10:12], 0)
	return reply
}
