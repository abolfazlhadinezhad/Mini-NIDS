import { Modal } from "./Modal";
import { utc, type Alert } from "./shared";

const ruleDescriptions: Record<string, string> = {
  "ARP-1":
    "Conflicting unsolicited ARP replies and a previously stable mapping.",
  "ARP-2":
    "Repeated unsolicited replies to the same target conflict with a stable IP-to-MAC mapping retained for up to 30 minutes of inactivity.",
  "DNS-1": "Conflicting DNS answers observed for the same transaction.",
  "DNS-2":
    "The DNS response path is inconsistent with resolver-specific ARP evidence.",
  "DNS-3":
    "The response conflicts with the client's learned DNS path or follows a disputed next hop.",
  "SYN-1":
    "High SYN rate and incomplete handshakes. Across many closed ports, the rate must remain high after counting verified refusals separately.",
  "HTTP-1":
    "Several established connections from one client kept their first HTTP headers incomplete while sending more header bytes.",
  "SCAN-TCP":
    "Distinct destination TCP ports exceeded the configured scan threshold.",
  "SCAN-UDP":
    "Many destination ports received UDP probes. Recognizable DNS replies, including partial captures, are excluded.",
  "SCAN-1": "TCP probing with SYN-ACK responses followed by initiator resets.",
  "SCAN-2": "TCP probing with completed connection handshakes.",
  "SCAN-3": "UDP probing supported by matched ICMP port-unreachable replies.",
};

export function AlertEvidence({
  detail,
  onClose,
}: {
  detail: Alert;
  onClose: () => void;
}) {
  return (
    <Modal title="Alert evidence" onClose={onClose}>
      <div className="detail-summary">
        <span className="rule-badge">{detail.rule_id}</span>
        <strong>{detail.attack}</strong>
      </div>
      <p className="muted">
        {ruleDescriptions[detail.rule_id] ||
          "Evidence recorded by the detection engine."}
      </p>
      <dl className="detail-grid">
        <div>
          <dt>Timestamp (UTC)</dt>
          <dd>{utc(detail.timestamp)}</dd>
        </div>
        <div>
          <dt>Source</dt>
          <dd>{detail.src}</dd>
        </div>
        <div>
          <dt>Destination</dt>
          <dd>{detail.dst}</dd>
        </div>
      </dl>
      <h3>Detection evidence</h3>
      <pre className="evidence">{JSON.stringify(detail.evidence, null, 2)}</pre>
    </Modal>
  );
}
