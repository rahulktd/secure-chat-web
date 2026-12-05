import { useState, useRef, useEffect, useCallback } from 'react';
import nacl from 'tweetnacl';
import util from 'tweetnacl-util';

const toHex = (bytes) => Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
const fromHex = (hex) => new Uint8Array(hex.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));

const STORAGE_KEYS = {
  token: 'term_msg_access_token',
  username: 'term_msg_username',
  room: 'term_msg_room_code',
  logsPrefix: 'term_msg_logs_',
};

const API_BASE_URL = 'https://rahulktd-secure-terminal-chat.hf.space';
const WS_BASE_URL = 'wss://rahulktd-secure-terminal-chat.hf.space';

function getInitialRoomCode() {
  const params = new URLSearchParams(window.location.search);
  const urlRoom = params.get('room')?.trim();
  if (urlRoom) return urlRoom.toUpperCase();

  return (localStorage.getItem(STORAGE_KEYS.room) || '').toUpperCase();
}

function loadRoomLogs(room, hasToken) {
  const cleanRoom = (room || '').trim().toUpperCase();
  if (cleanRoom) {
    try {
      const raw = sessionStorage.getItem(`${STORAGE_KEYS.logsPrefix}${cleanRoom}`);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed) && parsed.length > 0) {
          return parsed;
        }
      }
    } catch {
      // Ignore malformed sessionStorage entries
    }
  }

  return hasToken
    ? ['System: Session restored. Reconnecting to room...']
    : [];
}

function App() {
  const savedToken = localStorage.getItem(STORAGE_KEYS.token) || '';
  const savedUsername = localStorage.getItem(STORAGE_KEYS.username) || '';
  const initialRoom = getInitialRoomCode();

  // --- Auth State ---
  const [isLoggedIn, setIsLoggedIn] = useState(Boolean(savedToken));
  const [token, setToken] = useState(savedToken || null);
  const [username, setUsername] = useState(savedUsername);
  const [password, setPassword] = useState('');
  const [loginError, setLoginError] = useState('');

  // --- Chat State ---
  const [roomCode, setRoomCode] = useState(initialRoom);
  const [msgInput, setMsgInput] = useState('');
  const [logs, setLogs] = useState(() => loadRoomLogs(initialRoom, Boolean(savedToken)));
  const [isConnected, setIsConnected] = useState(false);
  const [hasPeerKey, setHasPeerKey] = useState(false);

  const ws = useRef(null);
  const myKeys = useRef(null);
  const peerKey = useRef(null);
  const logEndRef = useRef(null);
  const isFirstRoomSync = useRef(true);
  const hasAutoConnected = useRef(false);
  const intentionalClose = useRef(false);

  // Auto-scroll chat
  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  // Keep roomCode synced with localStorage, URL query string, and per-room logs
  useEffect(() => {
    const cleanRoom = roomCode.trim().toUpperCase();
    const url = new URL(window.location.href);

    if (cleanRoom) {
      localStorage.setItem(STORAGE_KEYS.room, cleanRoom);
      url.searchParams.set('room', cleanRoom);
    } else {
      localStorage.removeItem(STORAGE_KEYS.room);
      url.searchParams.delete('room');
    }

    window.history.replaceState({}, '', url.toString());

    if (isFirstRoomSync.current) {
      isFirstRoomSync.current = false;
      return;
    }

    setLogs(loadRoomLogs(cleanRoom, Boolean(token)));
  }, [roomCode, token]);

  // Persist current room's logs whenever they change
  useEffect(() => {
    const cleanRoom = roomCode.trim().toUpperCase();
    if (!cleanRoom) return;

    try {
      sessionStorage.setItem(`${STORAGE_KEYS.logsPrefix}${cleanRoom}`, JSON.stringify(logs));
    } catch {
      // Ignore storage quota errors
    }
  }, [logs, roomCode]);

  const addLog = useCallback((msg) => {
    setLogs((prev) => [...prev, msg]);
  }, []);

  const sendPublicKey = useCallback(() => {
    if (!ws.current || ws.current.readyState !== WebSocket.OPEN || !myKeys.current) return;
    ws.current.send(
      JSON.stringify({
        type: 'key_exchange',
        public_key: toHex(myKeys.current.publicKey),
      })
    );
  }, []);

  const joinRoom = useCallback((targetRoom) => {
    const cleanRoom = (targetRoom ?? roomCode).trim().toUpperCase();
    if (!cleanRoom) {
      addLog('System: Enter or generate a room code before connecting.');
      return;
    }

    if (ws.current && ws.current.readyState !== WebSocket.CLOSED) {
      intentionalClose.current = true;
      ws.current.close();
    }

    intentionalClose.current = false;
    peerKey.current = null;
    setHasPeerKey(false);

    myKeys.current = nacl.box.keyPair();
    const myPublicKeyHex = toHex(myKeys.current.publicKey);

    const uri = `${WS_BASE_URL}/ws/chat/${cleanRoom}/?token=${token}`;
    const socket = new WebSocket(uri);
    ws.current = socket;

    socket.onopen = () => {
      setIsConnected(true);
      addLog(`System: Connected to room ${cleanRoom}. Exchanging keys...`);
      socket.send(JSON.stringify({ type: 'key_exchange', public_key: myPublicKeyHex }));
      socket.send(JSON.stringify({ type: 'rekey_request', public_key: myPublicKeyHex }));
    };

    socket.onmessage = (event) => {
      const data = JSON.parse(event.data);

      if (data.type === 'key_exchange') {
        if (data.public_key && data.public_key !== myPublicKeyHex) {
          const incomingPeerKey = fromHex(data.public_key);
          const isNewOrChanged =
            !peerKey.current || toHex(peerKey.current) !== data.public_key;

          peerKey.current = incomingPeerKey;
          setHasPeerKey(true);

          if (isNewOrChanged) {
            addLog('System: Peer key synchronized. E2EE ready.');
            socket.send(JSON.stringify({ type: 'key_exchange', public_key: myPublicKeyHex }));
          }
        }
      }
      else if (data.type === 'rekey_request') {
        if (data.public_key && data.public_key !== myPublicKeyHex) {
          peerKey.current = fromHex(data.public_key);
          setHasPeerKey(true);
          socket.send(JSON.stringify({ type: 'key_exchange', public_key: myPublicKeyHex }));
        }
      }
      else if (data.type === 'encrypted_message') {
        if (data.sender_key !== myPublicKeyHex) {
          if (!peerKey.current) {
            socket.send(JSON.stringify({ type: 'rekey_request', public_key: myPublicKeyHex }));
            addLog('System: Received message before key sync; requesting peer key...');
            return;
          }

          try {
            const payloadBytes = fromHex(data.payload);
            const nonce = payloadBytes.slice(0, nacl.box.nonceLength);
            const ciphertext = payloadBytes.slice(nacl.box.nonceLength);
            const decryptedBytes = nacl.box.open(
              ciphertext,
              nonce,
              peerKey.current,
              myKeys.current.secretKey
            );

            if (decryptedBytes) {
              addLog(`[Incoming] ${util.encodeUTF8(decryptedBytes)}`);
            } else {
              addLog('System: Could not decrypt message (stale key). Requesting re-exchange...');
              peerKey.current = null;
              setHasPeerKey(false);
              socket.send(JSON.stringify({ type: 'rekey_request', public_key: myPublicKeyHex }));
            }
          } catch (e) {
            addLog(`System: Decryption error - ${e.message}`);
          }
        }
      }
    };

    socket.onerror = () => {
      addLog('System: Connection Error or Unauthorized.');
    };

    socket.onclose = (event) => {
      setIsConnected(false);
      peerKey.current = null;
      setHasPeerKey(false);

      if (!intentionalClose.current) {
        addLog('System: Disconnected.');
      }
      intentionalClose.current = false;

      if (event.code === 4001) {
        localStorage.removeItem(STORAGE_KEYS.token);
        localStorage.removeItem(STORAGE_KEYS.username);
        setToken(null);
        setIsLoggedIn(false);
      }
    };
  }, [addLog, roomCode, token]);

  // Automatically reconnect once on page load if token and roomCode are present
  useEffect(() => {
    if (hasAutoConnected.current) return;
    if (isLoggedIn && token && initialRoom) {
      hasAutoConnected.current = true;
      joinRoom(initialRoom);
    }
  }, [initialRoom, isLoggedIn, joinRoom, token]);

  // Clean up WebSocket on unmount
  useEffect(() => {
    return () => {
      if (ws.current) {
        intentionalClose.current = true;
        ws.current.close();
      }
    };
  }, []);

  const handleLogout = () => {
    if (ws.current) {
      intentionalClose.current = true;
      ws.current.close();
    }
    localStorage.removeItem(STORAGE_KEYS.token);
    localStorage.removeItem(STORAGE_KEYS.username);
    setToken(null);
    setUsername('');
    setIsLoggedIn(false);
    setIsConnected(false);
    setHasPeerKey(false);
    peerKey.current = null;
    setLogs([]);
  };

  // --- The HTTP Login Handshake ---
  const handleLogin = async (e) => {
    e.preventDefault();
    setLoginError('');

    try {
      const response = await fetch(`${API_BASE_URL}/api/token/`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
      });

      if (response.ok) {
        const data = await response.json();
        const cleanUser = username.trim();
        const activeRoom = roomCode.trim().toUpperCase();

        localStorage.setItem(STORAGE_KEYS.token, data.access);
        localStorage.setItem(STORAGE_KEYS.username, cleanUser);

        const existingRoomLogs = activeRoom
          ? loadRoomLogs(activeRoom, true).filter(
              (line) => line !== 'System: Session restored. Reconnecting to room...'
            )
          : [];

        setUsername(cleanUser);
        setToken(data.access);
        setIsLoggedIn(true);
        setPassword('');
        setLogs([
          ...existingRoomLogs,
          'System: Authentication successful. Ready to connect...',
        ]);
      } else {
        setLoginError('Invalid credentials. Access denied.');
      }
    } catch (err) {
      setLoginError('Failed to reach authentication server.');
    }
  };

  const generateCode = () => {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    let newCode = '';
    for (let i = 0; i < 6; i++) {
      newCode += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    setRoomCode(newCode);
  };

  const sendMessage = (e) => {
    e.preventDefault();
    if (!msgInput.trim() || !peerKey.current || !ws.current || ws.current.readyState !== WebSocket.OPEN) {
      return;
    }

    const formattedMessage = `${username}: ${msgInput}`;

    const nonce = nacl.randomBytes(nacl.box.nonceLength);
    const msgBytes = util.decodeUTF8(formattedMessage);
    const ciphertext = nacl.box(msgBytes, nonce, peerKey.current, myKeys.current.secretKey);

    const payload = new Uint8Array(nonce.length + ciphertext.length);
    payload.set(nonce);
    payload.set(ciphertext, nonce.length);

    ws.current.send(JSON.stringify({
      type: 'encrypted_message',
      sender_key: toHex(myKeys.current.publicKey),
      payload: toHex(payload)
    }));

    addLog(`[You] ${username}: ${msgInput}`);
    setMsgInput('');
  };

  // --- UI: The Login Screen ---
  if (!isLoggedIn) {
    return (
      <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '100vh', width: '100vw', backgroundColor: '#0a0a0a', color: '#00ff00', fontFamily: "'Courier New', Courier, monospace" }}>
        <form onSubmit={handleLogin} style={{ background: '#111', padding: '40px', border: '1px solid #333', display: 'flex', flexDirection: 'column', gap: '20px', width: '350px' }}>
          <h2 style={{ margin: 0, textAlign: 'center', color: '#fff' }}>[ SECURE LOGIN ]</h2>
          {loginError && <div style={{ color: '#ff0033', textAlign: 'center', fontSize: '0.9rem' }}>{loginError}</div>}
          <input
            type="text"
            placeholder="Username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            style={{ padding: '12px', background: '#000', color: '#00ff00', border: '1px solid #333', outline: 'none' }}
          />
          <input
            type="password"
            placeholder="Password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            style={{ padding: '12px', background: '#000', color: '#00ff00', border: '1px solid #333', outline: 'none' }}
          />
          <button type="submit" style={{ padding: '12px', background: '#00ff00', color: '#000', cursor: 'pointer', fontWeight: 'bold', border: 'none', marginTop: '10px' }}>
            AUTHENTICATE
          </button>
        </form>
      </div>
    );
  }

  // --- UI: The Chat Screen (Only renders if logged in) ---
  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100vh', width: '100vw', color: '#00ff00', fontFamily: "'Courier New', Courier, monospace", overflow: 'hidden' }}>
      <div style={{ padding: '15px 25px', background: '#111', borderBottom: '1px solid #333', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px' }}>
        <h2 style={{ margin: 0, fontSize: '1.2rem', color: '#fff' }}>[ Secure Web Messenger ]</h2>
        
        <div style={{ display: 'flex', gap: '10px', alignItems: 'center', flexWrap: 'wrap' }}>
          <span style={{ color: '#888', fontSize: '0.9rem' }}>Logged in as: <strong style={{color: '#00ffff'}}>{username}</strong></span>

          <button onClick={generateCode} disabled={isConnected} style={{ padding: '8px 15px', background: '#333', color: '#fff', cursor: isConnected ? 'not-allowed' : 'pointer', border: '1px solid #555', fontSize: '0.9rem' }}>
            NEW ROOM
          </button>

          <input
            type="text"
            placeholder="Room Code"
            value={roomCode}
            onChange={(e) => setRoomCode(e.target.value.toUpperCase())}
            disabled={isConnected}
            style={{ padding: '8px 15px', background: '#000', color: '#00ff00', border: '1px solid #333', outline: 'none', width: '100px', textAlign: 'center' }}
          />
          
          <button onClick={() => joinRoom()} disabled={isConnected} style={{ padding: '8px 20px', background: isConnected ? '#555' : '#00ff00', color: '#000', cursor: isConnected ? 'not-allowed' : 'pointer', fontWeight: 'bold', border: 'none' }}>
            {isConnected ? 'CONNECTED' : 'CONNECT'}
          </button>

          {isConnected && (
            <button onClick={sendPublicKey} style={{ padding: '8px 12px', background: '#222', color: '#00ffff', cursor: 'pointer', border: '1px solid #444', fontSize: '0.85rem' }}>
              SYNC KEY
            </button>
          )}

          <button onClick={handleLogout} style={{ padding: '8px 12px', background: '#222', color: '#ff6666', cursor: 'pointer', border: '1px solid #444', fontSize: '0.85rem' }}>
            LOGOUT
          </button>
        </div>
      </div>

      <div style={{ flexGrow: 1, padding: '25px', overflowY: 'auto', background: '#0a0a0a', display: 'flex', flexDirection: 'column', gap: '8px' }}>
        {logs.map((log, index) => (
          <div key={index} style={{
            color: log.startsWith('[You]') ? '#fff' : log.startsWith('[Incoming]') ? '#ff00ff' : '#00aa00',
            lineHeight: '1.5'
          }}>
            {log}
          </div>
        ))}
        <div ref={logEndRef} />
      </div>

      <div style={{ padding: '20px 25px', background: '#111', borderTop: '1px solid #333' }}>
        <form onSubmit={sendMessage} style={{ display: 'flex', gap: '15px' }}>
          <input
            type="text"
            placeholder={hasPeerKey ? 'Type your secure message...' : 'Waiting for peer key exchange...'}
            value={msgInput}
            onChange={(e) => setMsgInput(e.target.value)}
            disabled={!hasPeerKey}
            style={{ flexGrow: 1, padding: '12px 15px', background: '#000', color: '#00ff00', border: '1px solid #333', outline: 'none', fontSize: '1rem' }}
          />
          <button type="submit" disabled={!hasPeerKey} style={{ padding: '12px 30px', background: hasPeerKey ? '#00ff00' : '#333', color: '#000', cursor: hasPeerKey ? 'pointer' : 'not-allowed', fontWeight: 'bold', border: 'none', fontSize: '1rem' }}>
            SEND
          </button>
        </form>
      </div>
    </div>
  );
}

export default App;
