export function createWebRtcPeer(options: {
  privacyMode: 'balanced' | 'strict';
  iceServers?: RTCIceServer[];
}): RTCPeerConnection;

export function forwardDataChannel(channel: RTCDataChannel, bridgeUrl: string | URL): () => void;

export function serveBrowserWasm(channel: RTCDataChannel, options?: {
  kernels?: Record<string, Uint8Array>;
  timeoutMs?: number;
}): () => void;
