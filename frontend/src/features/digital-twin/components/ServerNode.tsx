// FinTwin AI — React Flow 커스텀 서버 노드

import React from 'react';
import { Handle, Position } from 'reactflow';
import type { NodeProps } from 'reactflow';
import type { TwinNode } from '../types';
import { NODE_STATUS_COLOR, NODE_STATUS_LABEL, THEME } from '../types/constants';

interface ServerNodeData extends TwinNode {
  selected?: boolean;
  relatedCveId?: string;
}

const ServerNode: React.FC<NodeProps<ServerNodeData>> = ({ data, selected }) => {
  const color = NODE_STATUS_COLOR[data.status] ?? '#6b7280';
  const statusLabel = NODE_STATUS_LABEL[data.status] ?? data.status;

  return (
    <div
      style={{
        background: THEME.surface,
        border: `2px solid ${selected ? THEME.accent : color}`,
        borderRadius: 4,
        padding: '8px 12px',
        minWidth: 140,
        boxShadow: selected ? `0 0 0 2px ${THEME.accent}44` : 'none',
        cursor: 'pointer',
      }}
    >
      <Handle type="target" position={Position.Top} style={{ background: THEME.border }} />

      {/* 상태 인디케이터 */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 4 }}>
        <span
          style={{
            width: 10,
            height: 10,
            borderRadius: '50%',
            background: color,
            flexShrink: 0,
          }}
        />
        <span style={{ fontSize: 11, color, fontWeight: 600 }}>{statusLabel}</span>
      </div>

      {/* 호스트명 */}
      <div style={{ fontSize: 13, fontWeight: 700, color: THEME.textPrimary, lineHeight: 1.3 }}>
        {data.hostname}
      </div>

      {/* 역할 */}
      <div style={{ fontSize: 11, color: THEME.textSecondary, marginTop: 2 }}>
        {data.role}
      </div>

      {/* 처리 용량 */}
      <div style={{ fontSize: 11, color: THEME.textSecondary, marginTop: 4 }}>
        {data.capacity_tpm.toLocaleString()} TPM
      </div>

      <Handle type="source" position={Position.Bottom} style={{ background: THEME.border }} />
    </div>
  );
};

export default ServerNode;
