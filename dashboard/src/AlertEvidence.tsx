import { Modal } from "./Modal";
import { utc, type Alert } from "./shared";

const ruleDescriptions: Record<string, string> = {
  "ARP-1":
    "Conflicting unsolicited ARP replies and a previously stable mapping.",
  "DNS-1": "Conflicting DNS answers observed for the same transaction.",
  "DNS-2":
    "DNS response MAC differs from a stable ARP mapping for the resolver.",
  "DNS-3": "DNS response MAC differs from the learned resolver identity.",
  "SYN-1":
    "High SYN attempt rate with an elevated incomplete connection ratio.",
  "SCAN-TCP":
    "Distinct destination TCP ports exceeded the configured scan threshold.",
  "SCAN-UDP":
    "Distinct destination UDP ports exceeded the configured scan threshold.",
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
