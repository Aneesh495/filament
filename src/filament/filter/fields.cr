# =============================================================================
# fields.cr - Registry of FQL field names
# =============================================================================
#
# Lists every field a dissector can store on a decoded packet, plus the
# either-direction aliases (ip.addr, ipv6.addr, tcp.port, udp.port) that the
# compiler expands. Filters that name anything else can never match, so the
# engine rejects them instead of silently returning no packets.
# =============================================================================

require "./ast"

module Filament
  module Filter
    class UnknownFieldError < Exception
    end

    module FieldRegistry
      FIELDS = Set{
        "arp.dst_ip", "arp.dst_mac", "arp.hlen", "arp.htype", "arp.is_gratuitous",
        "arp.is_probe", "arp.opcode", "arp.operation_name", "arp.plen", "arp.ptype",
        "arp.src_ip", "arp.src_mac", "dhcp.broadcast", "dhcp.chaddr", "dhcp.ciaddr",
        "dhcp.dns_servers", "dhcp.domain_name", "dhcp.giaddr", "dhcp.has_magic_cookie", "dhcp.hlen",
        "dhcp.hostname", "dhcp.htype", "dhcp.lease_time", "dhcp.msg_type", "dhcp.msg_type_name",
        "dhcp.op", "dhcp.requested_ip", "dhcp.router", "dhcp.secs", "dhcp.server_id",
        "dhcp.siaddr", "dhcp.subnet_mask", "dhcp.xid", "dhcp.yiaddr", "dns.aa",
        "dns.ancount", "dns.answers", "dns.arcount", "dns.is_response", "dns.nscount",
        "dns.opcode", "dns.qdcount", "dns.qname", "dns.qtype", "dns.ra",
        "dns.rcode", "dns.rcode_name", "dns.rd", "dns.tc", "dns.tx_id",
        "eth.dst", "eth.dst.broadcast", "eth.dst.multicast", "eth.src", "eth.src.local",
        "eth.type", "http.authorization", "http.chunk_size", "http.content_length", "http.content_type",
        "http.cookie", "http.host", "http.location", "http.method", "http.reason",
        "http.server", "http.set_cookie", "http.status_code", "http.transfer_encoding", "http.type",
        "http.uri", "http.user_agent", "http.version", "icmp.checksum", "icmp.checksum_valid",
        "icmp.code", "icmp.code_desc", "icmp.gateway", "icmp.ident", "icmp.next_hop_mtu",
        "icmp.orig.dst", "icmp.orig.dst_port", "icmp.orig.proto", "icmp.orig.src", "icmp.orig.src_port",
        "icmp.seq", "icmp.type", "icmp.type_name", "icmpv6.checksum", "icmpv6.code",
        "icmpv6.ident", "icmpv6.mtu", "icmpv6.ndp.opt_mtu", "icmpv6.ndp.override", "icmpv6.ndp.router",
        "icmpv6.ndp.solicited", "icmpv6.ndp.source_mac", "icmpv6.ndp.target_mac", "icmpv6.seq", "icmpv6.target_ip",
        "icmpv6.type", "icmpv6.type_name", "ip.addr", "ip.checksum", "ip.checksum_valid",
        "ip.dscp", "ip.dst", "ip.ecn", "ip.flags.df", "ip.flags.mf",
        "ip.flags.res", "ip.frag_offset", "ip.hdr_len", "ip.id", "ip.options",
        "ip.proto", "ip.src", "ip.total_len", "ip.ttl", "ip.version",
        "ipv6.addr", "ipv6.dst", "ipv6.extensions", "ipv6.flow_label", "ipv6.frag.id",
        "ipv6.frag.m", "ipv6.frag.offset", "ipv6.hop_limit", "ipv6.next_header", "ipv6.payload_len",
        "ipv6.src", "ipv6.traffic_class", "ipv6.version", "ntp.li", "ntp.mode",
        "ntp.mode_name", "ntp.poll", "ntp.precision", "ntp.root_delay", "ntp.root_dispersion",
        "ntp.stratum", "ntp.tx_time", "ntp.version", "ppp.address", "ppp.control",
        "ppp.protocol", "qinq.inner_type", "qinq.inner_vid", "qinq.outer_vid", "sll.addr_len",
        "sll.arphrd", "sll.packet_type", "sll.protocol", "tcp.ack", "tcp.checksum",
        "tcp.dst_port", "tcp.flags.ack", "tcp.flags.cwr", "tcp.flags.ece", "tcp.flags.fin",
        "tcp.flags.psh", "tcp.flags.rst", "tcp.flags.syn", "tcp.flags.urg", "tcp.flags_str",
        "tcp.hdr_len", "tcp.options.mss", "tcp.options.sack_blocks", "tcp.options.sack_permitted", "tcp.options.tsecr",
        "tcp.options.tsval", "tcp.options.window_scale", "tcp.port", "tcp.seq", "tcp.src_port",
        "tcp.urgent_ptr", "tcp.window_size", "tls.alpn", "tls.cipher_suites", "tls.content_type",
        "tls.handshake_name", "tls.handshake_type", "tls.legacy_version", "tls.record_length", "tls.selected_cipher",
        "tls.sni", "tls.type", "tls.version", "udp.checksum", "udp.dst_port",
        "udp.length", "udp.port", "udp.src_port", "vlan.dei", "vlan.id",
        "vlan.inner_type", "vlan.pcp", "ws.close_code", "ws.fin", "ws.masked",
        "ws.opcode", "ws.opcode_name", "ws.payload_len", "ws.text_sample",
      }

      def self.known?(name : String) : Bool
        FIELDS.includes?(name)
      end

      # Returns the unknown field names used by an expression, in source order.
      def self.unknown_fields(expr : Expr?) : Array(String)
        found = [] of String
        collect(expr, found)
        found
      end

      private def self.collect(expr : Expr?, found : Array(String)) : Nil
        case expr
        when FieldAccessExpr
          found << expr.field_name unless known?(expr.field_name) || found.includes?(expr.field_name)
        when UnaryOpExpr
          collect(expr.expr, found)
        when BinaryOpExpr
          collect(expr.left, found)
          collect(expr.right, found)
        end
      end

      def self.validate!(expr : Expr?) : Nil
        unknown = unknown_fields(expr)
        return if unknown.empty?
        names = unknown.map { |f| "'#{f}'" }.join(", ")
        raise UnknownFieldError.new("unknown FQL field #{names} (see docs/fql_reference.md for supported fields)")
      end
    end
  end
end
