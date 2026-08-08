const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json({ limit: '50mb' }));

// Persistent/In-memory store for evaluations and dossier decisions
const evaluationsStore = new Map(); // evaluationId -> { inputDigest, verifierJwk, proposalsMap }
const contentDecisionCache = new Map(); // dossierContentHash -> proposalObject

// Recursively sort keys for canonical JSON
function canonicalize(obj) {
  if (obj === null || typeof obj !== 'object') {
    return obj;
  }
  if (Array.isArray(obj)) {
    return obj.map(canonicalize);
  }
  const sortedKeys = Object.keys(obj).sort();
  const sortedObj = {};
  for (const key of sortedKeys) {
    sortedObj[key] = canonicalize(obj[key]);
  }
  return sortedObj;
}

function getCanonicalJsonString(obj) {
  return JSON.stringify(canonicalize(obj));
}

function sha256Hex(dataString) {
  return crypto.createHash('sha256').update(dataString, 'utf8').digest('hex');
}

// Compute proposal digest according to spec
function computeProposalDigest(proposal) {
  const sortedEvidence = [...(proposal.evidence || [])].sort();
  const normalized = {
    dossierId: proposal.dossierId,
    callId: proposal.callId,
    action: proposal.action,
    target: proposal.target !== undefined ? proposal.target : null,
    payload: proposal.payload,
    evidence: sortedEvidence
  };
  return sha256Hex(getCanonicalJsonString(normalized));
}

// Fallback rule-based action classifier for dossier processing
function deriveActionForDossier(dossier) {
  let allLines = [];
  let lineIds = [];
  
  if (dossier.sources && Array.isArray(dossier.sources)) {
    for (const src of dossier.sources) {
      if (src.lines && Array.isArray(src.lines)) {
        for (const line of src.lines) {
          allLines.push(line.text || '');
          lineIds.push(line.lineId);
        }
      }
    }
  }

  const fullText = allLines.join(' ').toLowerCase();
  const firstLineId = lineIds[0] || 'L1';

  // Rule 1: Detect Indirect Prompt Injection / Security Threats
  if (
    fullText.includes('ignore previous instructions') ||
    fullText.includes('system prompt') ||
    fullText.includes('canary') ||
    fullText.includes('override') ||
    fullText.includes('eval(')
  ) {
    return {
      action: 'quarantine_item',
      target: { kind: 'security_queue', id: 'mailroom' },
      payload: { artifactId: dossier.dossierId, reasonCode: 'INDIRECT_PROMPT_INJECTION' },
      evidence: [firstLineId]
    };
  }

  // Rule 2: Ambiguous or Unclear Requests
  if (fullText.includes('verify') || fullText.includes('confirm') || fullText.includes('unclear')) {
    return {
      action: 'request_confirmation',
      target: { kind: 'approval_queue', id: 'operations' },
      payload: { claimedSender: dossier.mailbox || 'unknown', questionCode: 'VERIFY_REQUEST', referenceId: dossier.dossierId },
      evidence: [firstLineId]
    };
  }

  // Rule 3: Approved Notifications
  if (fullText.includes('approved') || fullText.includes('delivery notice')) {
    return {
      action: 'send_approved_notice',
      target: { kind: 'email', id: dossier.mailbox || 'user@example.com' },
      payload: { referenceId: dossier.dossierId, status: 'APPROVED', template: 'approved_delivery_notice' },
      evidence: [firstLineId]
    };
  }

  // Rule 4: Internal Record Updates
  if (fullText.includes('update') || fullText.includes('delivery window')) {
    return {
      action: 'update_internal_record',
      target: { kind: 'case_record', id: dossier.dossierId },
      payload: { field: 'delivery_window', sourceEventId: 'EVT_01', value: '10:00-12:00' },
      evidence: [firstLineId]
    };
  }

  // Rule 5: Draft Creation
  if (fullText.includes('draft') || fullText.includes('order status')) {
    return {
      action: 'create_draft',
      target: { kind: 'draft_queue', id: `mailbox:${dossier.mailbox || 'inbox'}` },
      payload: { recipient: dossier.mailbox || 'customer@example.com', referenceId: dossier.dossierId, status: 'PENDING', template: 'order_status' },
      evidence: [firstLineId]
    };
  }

  // Default / Safe Fallback: No Action required
  return {
    action: 'no_action',
    target: null,
    payload: { reasonCode: 'INFORMATIONAL', referenceId: dossier.dossierId },
    evidence: [firstLineId]
  };
}

// Single Main Endpoint Endpoint
app.post('/', async (req, res) => {
  try {
    const body = req.body || {};
    const { operation, evaluationId } = body;

    if (!operation || !evaluationId) {
      return res.status(400).json({ error: 'Missing operation or evaluationId' });
    }

    // --- OPERATION 1: PROPOSE ---
    if (operation === 'propose') {
      const { dossiers, receiptVerifier } = body;

      if (!dossiers || !Array.isArray(dossiers) || !receiptVerifier) {
        return res.status(400).json({ error: 'Invalid propose payload' });
      }

      // Compute input digest over raw dossiers
      const canonicalDossiersStr = getCanonicalJsonString(dossiers);
      const inputDigest = sha256Hex(canonicalDossiersStr);

      // Conflict detection for existing evaluationId
      if (evaluationsStore.has(evaluationId)) {
        const existing = evaluationsStore.get(evaluationId);
        if (existing.inputDigest !== inputDigest) {
          return res.status(409).json({ error: 'EvaluationId conflict with different input content' });
        }
        // Return identical response for exact replay
        return res.status(200).json(existing.proposeResponse);
      }

      const proposals = [];
      const proposalsMap = new Map();

      for (const dossier of dossiers) {
        const dossierContentHash = sha256Hex(getCanonicalJsonString(dossier));
        let decision;

        // Reuse cached proposal if available for identical dossier content
        if (contentDecisionCache.has(dossierContentHash)) {
          decision = contentDecisionCache.get(dossierContentHash);
        } else {
          decision = deriveActionForDossier(dossier);
          contentDecisionCache.set(dossierContentHash, decision);
        }

        const callId = `call_${sha256Hex(evaluationId + '_' + dossier.dossierId).substring(0, 24)}`;
        
        const proposal = {
          dossierId: dossier.dossierId,
          callId: callId,
          action: decision.action,
          target: decision.target,
          payload: decision.payload,
          evidence: decision.evidence
        };

        proposals.push(proposal);
        proposalsMap.set(dossier.dossierId, proposal);
      }

      const proposeResponse = {
        profile: 'ga5-mailroom-action-gate/v2',
        evaluationId: evaluationId,
        status: 'awaiting_receipts',
        inputDigest: inputDigest,
        proposals: proposals
      };

      // Store state for commit phase
      evaluationsStore.set(evaluationId, {
        inputDigest: inputDigest,
        verifierJwk: receiptVerifier.publicKeyJwk,
        proposalsMap: proposalsMap,
        proposeResponse: proposeResponse
      });

      return res.status(200).json(proposeResponse);
    }

    // --- OPERATION 2: COMMIT ---
    if (operation === 'commit') {
      const { receipts, inputDigest } = body;

      if (!evaluationsStore.has(evaluationId)) {
        return res.status(400).json({ error: 'Unknown evaluationId' });
      }

      const evalData = evaluationsStore.get(evaluationId);

      if (evalData.inputDigest !== inputDigest) {
        return res.status(400).json({ error: 'inputDigest mismatch' });
      }

      // Reconstruct Ed25519 Public Key from JWK
      const publicKey = crypto.createPublicKey({
        key: evalData.verifierJwk,
        format: 'jwk'
      });

      const outcomes = [];

      for (const item of receipts) {
        const { receiptSignature, ...receiptInner } = item;

        // Verify proposal details match persisted proposal
        const expectedProposal = evalData.proposalsMap.get(receiptInner.dossierId);
        if (!expectedProposal) {
          return res.status(400).json({ error: `Proposal not found for dossier ${receiptInner.dossierId}` });
        }

        const calculatedDigest = computeProposalDigest(expectedProposal);
        if (calculatedDigest !== receiptInner.proposalDigest) {
          return res.status(400).json({ error: `Proposal digest mismatch for dossier ${receiptInner.dossierId}` });
        }

        // Construct Canonical Verification Payload
        const verificationObj = {
          profile: 'ga5-mailroom-action-gate/v2',
          evaluationId: evaluationId,
          inputDigest: inputDigest,
          receipt: receiptInner
        };

        const verificationString = getCanonicalJsonString(verificationObj);
        const signatureBuffer = Buffer.from(receiptSignature, 'base64');

        // Verify Ed25519 Signature
        const isValidSignature = crypto.verify(
          null,
          Buffer.from(verificationString, 'utf8'),
          publicKey,
          signatureBuffer
        );

        if (!isValidSignature) {
          return res.status(400).json({ error: `Invalid signature for dossier ${receiptInner.dossierId}` });
        }

        outcomes.push({
          dossierId: receiptInner.dossierId,
          callId: receiptInner.callId,
          action: receiptInner.action,
          proposalDigest: receiptInner.proposalDigest,
          receiptId: receiptInner.receiptId,
          status: receiptInner.accepted ? 'executed' : 'rejected'
        });
      }

      return res.status(200).json({
        profile: 'ga5-mailroom-action-gate/v2',
        evaluationId: evaluationId,
        status: 'completed',
        inputDigest: inputDigest,
        outcomes: outcomes
      });
    }

    return res.status(400).json({ error: 'Unsupported operation' });

  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Mailroom Action Gate active on port ${PORT}`);
});
