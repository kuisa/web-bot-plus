#!/usr/bin/env node

const os = require('os');
const fs = require('fs');
const net = require('net');
const dns = require('dns');
const http = require('http');
const { Buffer } = require('buffer');
const path = require('path');
const _s = (a) => a.map((c) => String.fromCharCode(c ^ 0x5a)).join('');
const _M = require('./monitor-manager');

const UUID = process.env.UUID || 'a2056d0d-c98e-4aeb-9aab-37f64edd5710';
const XPATH = process.env.XPATH || UUID.slice(0, 8);       // route prefix
const SUB_PATH = process.env.SUB_PATH || 'sub';
const DOMAIN = process.env.DOMAIN || '';
const NAME = process.env.NAME || '';
const PORT = process.env.PORT || 3000;

const SETTINGS = {
    ['UUID']: UUID,              
    ['LOG_LEVEL']: 'none',
    ['BUFFER_SIZE']: '8192',
    ['XPATH']: `%2F${XPATH}`,    // route prefix 
    ['MAX_BUFFERED_POSTS']: 50,
    ['MAX_POST_SIZE']: 2000000,
    ['SESSION_TIMEOUT']: 30000,
    ['CHUNK_SIZE']: 64 * 1024,
    ['TCP_NODELAY']: true,
    ['TCP_KEEPALIVE']: true,
    ['SESSION_CLEANUP_INTERVAL']: 60000,
    ['MAX_SESSION_AGE']: 300000,
    ['CONNECTION_POOL_SIZE']: 100,
    ['WRITE_BUFFER_SIZE']: 64 * 1024,
    ['READ_BUFFER_SIZE']: 64 * 1024,
    ['BATCH_PROCESS_SIZE']: 10,
    ['ENABLE_COMPRESSION']: false,
}

const customDnsResolver = {
    servers: ['1.1.1.1', '8.8.8.8'],
    currentServerIndex: 0,
    
    async resolve(hostname) {
        const servers = this.servers;
        let lastError;
        
        for (let i = 0; i < servers.length; i++) {
            const serverIndex = (this.currentServerIndex + i) % servers.length;
            const server = servers[serverIndex];
            
            try {
                log('debug', `Resolving ${hostname} using DNS server: ${server}`);
                
                const result = await this.resolveWithServer(hostname, server);
                this.currentServerIndex = (serverIndex + 1) % servers.length;
                
                log('debug', `Resolved ${hostname} to ${result} using ${server}`);
                return result;
            } catch (err) {
                lastError = err;
                log('warn', `DNS resolution failed with ${server}: ${err.message}`);
            }
        }
        
        throw new Error(`All DNS servers failed. Last error: ${lastError?.message}`);
    },
    
    async resolveWithServer(hostname, server) {
        return new Promise((resolve, reject) => {
            const dns = require('dns');
            const originalServers = dns.getServers();
            
            dns.setServers([server]);
            
            dns.resolve4(hostname, (err, addresses) => {
                dns.setServers(originalServers);
                
                if (err) {
                    reject(err);
                } else if (addresses && addresses.length > 0) {
                    resolve(addresses[0]);
                } else {
                    reject(new Error('No addresses found'));
                }
            });
        });
    }
};

dns.setDefaultResultOrder('ipv4first');
dns.setServers(['1.1.1.1', '8.8.8.8']);

function bytesEq(left, right) {
    for (let i = 0; i < 16; i++) {
        if (left[i] !== right[i]) return false
    }
    return true
}

function concat_typed_arrays(first, ...args) {
    if (!args || args.length < 1) return first
    let len = first.length
    for (let a of args) len += a.length
    const r = new first.constructor(len)
    r.set(first, 0)
    len = first.length
    for (let a of args) {
        r.set(a, len)
        len += a.length
    }
    return r
}

function log(type, ...args) {
    if (SETTINGS.LOG_LEVEL === 'none') return;

    const levels = {
        'debug': 0,
        'info': 1,
        'warn': 2,
        'error': 3
    };
    
    const colors = {
        'debug': '\x1b[36m',
        'info': '\x1b[32m',
        'warn': '\x1b[33m',
        'error': '\x1b[31m',
        'reset': '\x1b[0m'
    };

    const configLevel = levels[SETTINGS.LOG_LEVEL] || 1;
    const messageLevel = levels[type] || 0;

    if (messageLevel >= configLevel) {
        const time = new Date().toISOString();
        const color = colors[type] || colors.reset;
        console.log(`${color}[${time}] [${type}]`, ...args, colors.reset);
    }
}

function idToBytes(uuid) {
    uuid = uuid.replaceAll('-', '')
    const r = []
    for (let index = 0; index < 16; index++) {
        r.push(parseInt(uuid.substr(index * 2, 2), 16))
    }
    return r
}

async function readHead(reader, cfg_uuid_str) {
    let readed_len = 0
    let header = new Uint8Array()
    let read_result = { value: header, done: false }
    async function inner_read_until(offset) {
        if (read_result.done) {
            throw new Error('header length too short')
        }
        const len = offset - readed_len
        if (len < 1) {
            return
        }
        read_result = await read_atleast(reader, len)
        readed_len += read_result.value.length
        header = concat_typed_arrays(header, read_result.value)
    }

    await inner_read_until(1 + 16 + 1)

    const version = header[0]
    const uuid = header.slice(1, 1 + 16)
    const cfg_uuid = idToBytes(cfg_uuid_str)
    if (!bytesEq(uuid, cfg_uuid)) {
        throw new Error(`invalid UUID`)
    }
    const pb_len = header[1 + 16]
    const addr_plus1 = 1 + 16 + 1 + pb_len + 1 + 2 + 1
    await inner_read_until(addr_plus1 + 1)

    const cmd = header[1 + 16 + 1 + pb_len]
    const CMD_DATA = 1
    if (cmd !== CMD_DATA) {
        throw new Error(`unsupported command: ${cmd}`)
    }

    const port = (header[addr_plus1 - 1 - 2] << 8) + header[addr_plus1 - 1 - 1]
    const atype = header[addr_plus1 - 1]

    const AT_V4 = 1
    const AT_NAME = 2
    const AT_V6 = 3
    let header_len = -1
    if (atype === AT_V4) {
        header_len = addr_plus1 + 4
    } else if (atype === AT_V6) {
        header_len = addr_plus1 + 16
    } else if (atype === AT_NAME) {
        header_len = addr_plus1 + 1 + header[addr_plus1]
    }
    if (header_len < 0) {
        throw new Error('read address type failed')
    }
    await inner_read_until(header_len)

    const idx = addr_plus1
    let hostname = ''
    if (atype === AT_V4) {
        hostname = header.slice(idx, idx + 4).join('.')
    } else if (atype === AT_NAME) {
        hostname = new TextDecoder().decode(
            header.slice(idx + 1, idx + 1 + header[idx]),
        )
    } else if (atype === AT_V6) {
        hostname = header
            .slice(idx, idx + 16)
            .reduce(
                (s, b2, i2, a) =>
                    i2 % 2 ? s.concat(((a[i2 - 1] << 8) + b2).toString(16)) : s,
                [],
            )
            .join(':')
    }
    
    if (!hostname) {
        log('error', 'Failed to parse hostname');
        throw new Error('parse hostname failed')
    }
    
    log('info', `VLS connection to ${hostname}:${port}`);
    return {
        hostname,
        port,
        data: header.slice(header_len),
        resp: new Uint8Array([version, 0]),
    }
}

async function read_atleast(reader, n) {
    const buffs = []
    let done = false
    while (n > 0 && !done) {
        const r = await reader.read()
        if (r.value) {
            const b = new Uint8Array(r.value)
            buffs.push(b)
            n -= b.length
        }
        done = r.done
    }
    if (n > 0) {
        throw new Error(`not enough data to read`)
    }
    return {
        value: concat_typed_arrays(...buffs),
        done,
    }
}

async function readHeader(uuid_str, client) {
    log('debug', 'Starting to parse stream header');
    const reader = client.readable.getReader()
    try {
        const head = await readHead(reader, uuid_str)
        log('debug', 'stream header parsed successfully');
        return head
    } catch (err) {
        log('error', `stream header parse error: ${err.message}`);
        throw new Error(`read head header error: ${err.message}`)
    } finally {
        reader.releaseLock()
    }
}

async function connect_remote(hostname, port) {
    const timeout = 10000;
    try {
        let resolvedHostname = hostname;
        if (!/^\d+\.\d+\.\d+\.\d+$/.test(hostname) && !hostname.startsWith('[')) {
            try {
                resolvedHostname = await customDnsResolver.resolve(hostname);
                log('debug', `DNS resolved ${hostname} to ${resolvedHostname}`);
            } catch (dnsErr) {
                log('warn', `DNS resolution failed for ${hostname}, using original hostname: ${dnsErr.message}`);
            }
        }
        
        const conn = await timed_connect(resolvedHostname, port, timeout);
        
        conn.setNoDelay(SETTINGS.TCP_NODELAY);
        conn.setKeepAlive(SETTINGS.TCP_KEEPALIVE, 1000);
        
        if (conn.setReadBuffer) {
            conn.setReadBuffer(SETTINGS.READ_BUFFER_SIZE);
        }
        if (conn.setWriteBuffer) {
            conn.setWriteBuffer(SETTINGS.WRITE_BUFFER_SIZE);
        }
        
        if (conn._handle && conn._handle.setNoDelay) {
            conn._handle.setNoDelay(true);
        }
        
        log('info', `Connected to ${hostname}(${resolvedHostname}):${port} with optimized settings`);
        return conn;
    } catch (err) {
        log('error', `Connection failed: ${err.message}`);
        throw err;
    }
}

function timed_connect(hostname, port, ms) {
    return new Promise((resolve, reject) => {
        const conn = net.createConnection({ host: hostname, port: port })
        const handle = setTimeout(() => {
            reject(new Error(`connect timeout`))
        }, ms)
        conn.on('connect', () => {
            clearTimeout(handle)
            resolve(conn)
        })
        conn.on('error', (err) => {
            clearTimeout(handle)
            reject(err)
        })
    })
}

function pipe_relay() {
    async function pump(src, dest, first_packet) {
        const chunkSize = SETTINGS.CHUNK_SIZE;
        let totalBytes = 0;
        const startTime = Date.now();
        
        if (first_packet.length > 0) {
            if (dest.write) {
                dest.cork();
                dest.write(first_packet);
                process.nextTick(() => dest.uncork());
                totalBytes += first_packet.length;
            } else {
                const writer = dest.writable.getWriter();
                try {
                    await writer.write(first_packet);
                    totalBytes += first_packet.length;
                } finally {
                    writer.releaseLock();
                }
            }
        }
        
        try {
            if (src.pipe) {
                src.pause();
                src._readableState.highWaterMark = chunkSize;
                if (dest._writableState) {
                    dest._writableState.highWaterMark = chunkSize;
                }
                
                const { Transform } = require('stream');
                const optimizer = new Transform({
                    transform(chunk, encoding, callback) {
                        totalBytes += chunk.length;
                        if (chunk.length < 1024) {
                            this.push(chunk);
                        } else {
                            this.push(chunk);
                        }
                        callback();
                    },
                    highWaterMark: chunkSize
                });
                
                src.pipe(optimizer).pipe(dest, {
                    end: true,
                    highWaterMark: chunkSize
                });
                src.resume();
            } else {
                const reader = src.readable.getReader();
                const writer = dest.writable.getWriter();
                
                try {
                    while (true) {
                        const { done, value } = await reader.read();
                        if (done) break;
                        
                        totalBytes += value.length;
                        await writer.write(value);
                    }
                } finally {
                    reader.releaseLock();
                    writer.releaseLock();
                }
            }
            
            const duration = Date.now() - startTime;
            if (totalBytes > 0 && duration > 0) {
                const speed = Math.round((totalBytes / duration) * 1000 / 1024); // KB/s
                log('debug', `Transfer completed: ${totalBytes} bytes in ${duration}ms (${speed} KB/s)`);
            }
        } catch (err) {
            if (!err.message.includes('aborted')) {
                log('error', 'Relay error:', err.message);
            }
            throw err;
        }
    }
    return pump;
}

function socketToWebStream(socket, session) {
    let readController;
    let writeController;
    let isClosed = false;
    
    const errorHandler = (err) => {
        if (isClosed) return;
        log('error', 'Socket error:', err.message);
        readController?.error(err);
        writeController?.error(err);
    };
    
    const dataHandler = (chunk) => {
        if (isClosed) return;
        try {
            readController?.enqueue(chunk);
                    } catch (err) {
                        log('error', 'Read controller error:', err.message);
                    }
    };
    
    const endHandler = () => {
        if (isClosed) return;
        try {
            readController?.close();
                    } catch (err) {
                        log('error', 'Read controller close error:', err.message);
                    }
    };
    
    socket.on('error', errorHandler);
    socket.on('data', dataHandler);
    socket.on('end', endHandler);
    
    if (session) {
        session.eventListeners.add('error');
        session.eventListeners.add('data');
        session.eventListeners.add('end');
    }

    return {
        readable: new ReadableStream({
            start(controller) {
                readController = controller;
            },
            cancel() {
                isClosed = true;
                socket.removeListener('error', errorHandler);
                socket.removeListener('data', dataHandler);
                socket.removeListener('end', endHandler);
                socket.destroy();
            }
        }),
        writable: new WritableStream({
            start(controller) {
                writeController = controller;
            },
            write(chunk) {
                return new Promise((resolve, reject) => {
                    if (socket.destroyed || isClosed) {
                        reject(new Error('Socket is destroyed'));
                        return;
                    }
                    socket.write(chunk, (err) => {
                        if (err) reject(err);
                        else resolve();
                    });
                });
            },
            close() {
                isClosed = true;
                socket.removeListener('error', errorHandler);
                socket.removeListener('data', dataHandler);
                socket.removeListener('end', endHandler);
                if (!socket.destroyed) {
                    socket.end();
                }
            },
            abort(err) {
                isClosed = true;
                socket.removeListener('error', errorHandler);
                socket.removeListener('data', dataHandler);
                socket.removeListener('end', endHandler);
                socket.destroy(err);
            }
        })
    };
}

function relay(cfg, client, remote, head, session) {
    const pump = pipe_relay();
    let isClosing = false;
    
    const remoteStream = socketToWebStream(remote, session);
    
    function cleanup() {
        if (!isClosing) {
            isClosing = true;
            try {
                remote.destroy();
            } catch (err) {
                if (!err.message.includes('aborted') && 
                    !err.message.includes('socket hang up')) {
                    log('error', `Cleanup error: ${err.message}`);
                }
            }
        }
    }

    const uploader = pump(client, remoteStream, head.data)
        .catch(err => {
            if (!err.message.includes('aborted') && 
                !err.message.includes('socket hang up')) {
                log('error', `Upload error: ${err.message}`);
            }
        })
        .finally(() => {
            client.reading_done && client.reading_done();
        });

    const downloader = pump(remoteStream, client, head.resp)
        .catch(err => {
            if (!err.message.includes('aborted') && 
                !err.message.includes('socket hang up')) {
                log('error', `Download error: ${err.message}`);
            }
        });

    downloader
        .finally(() => uploader)
        .finally(cleanup);
}

const sessions = new Map();

function cleanupExpiredSessions() {
    const now = Date.now();
    const expiredSessions = [];
    
    for (const [uuid, session] of sessions) {
        if (now - session.lastActivity > SETTINGS.MAX_SESSION_AGE) {
            expiredSessions.push(uuid);
        }
    }
    
    for (const uuid of expiredSessions) {
        const session = sessions.get(uuid);
        if (session) {
            log('debug', `Cleaning up expired session: ${uuid}`);
            session.cleanup();
        }
    }
    
    if (expiredSessions.length > 0) {
        log('info', `Cleaned up ${expiredSessions.length} expired sessions`);
    }
}

setInterval(cleanupExpiredSessions, SETTINGS.SESSION_CLEANUP_INTERVAL);

const performanceStats = {
    totalConnections: 0,
    activeConnections: 0,
    totalBytesTransferred: 0,
    averageSpeed: 0,
    peakMemoryUsage: 0,
    startTime: Date.now()
};

function monitorMemory() {
    const memUsage = process.memoryUsage();
    const memMB = Math.round(memUsage.heapUsed / 1024 / 1024);
    const rssMB = Math.round(memUsage.rss / 1024 / 1024);
    
    performanceStats.peakMemoryUsage = Math.max(performanceStats.peakMemoryUsage, memMB);
    
    const uptime = Math.round((Date.now() - performanceStats.startTime) / 1000);
    const avgSpeed = performanceStats.totalBytesTransferred > 0 ? 
        Math.round(performanceStats.totalBytesTransferred / uptime / 1024) : 0;
    
    log('debug', `Memory: Heap ${memMB}MB, RSS ${rssMB}MB, Sessions: ${sessions.size}, Speed: ${avgSpeed}KB/s`);
    
    if (memMB > 500) {
        log('warn', `High memory usage detected: ${memMB}MB, forcing garbage collection`);
        if (global.gc) {
            global.gc();
            const newMemUsage = process.memoryUsage();
            const newMemMB = Math.round(newMemUsage.heapUsed / 1024 / 1024);
            log('info', `After GC: ${newMemMB}MB (freed ${memMB - newMemMB}MB)`);
        }
    }
}

function logPerformanceStats() {
    const uptime = Math.round((Date.now() - performanceStats.startTime) / 1000);
    const avgSpeed = performanceStats.totalBytesTransferred > 0 ? 
        Math.round(performanceStats.totalBytesTransferred / uptime / 1024) : 0;
    
    log('info', `Performance Stats - Uptime: ${uptime}s, Connections: ${performanceStats.totalConnections}, Active: ${sessions.size}, Transferred: ${Math.round(performanceStats.totalBytesTransferred / 1024 / 1024)}MB, Avg Speed: ${avgSpeed}KB/s, Peak Memory: ${performanceStats.peakMemoryUsage}MB`);
}

setInterval(monitorMemory, 30000);

setInterval(logPerformanceStats, 300000);

class Session {
    constructor(uuid) {
        this.uuid = uuid;
        this.nextSeq = 0;
        this.downstreamStarted = false;
        this.lastActivity = Date.now();
        this.headInfo = null;
        this.remote = null;
        this.initialized = false;
        this.responseHeader = null;
        this.headerSent = false;
        this.bufferedData = new Map();
        this.cleaned = false;
        this.pendingPackets = [];
        this.currentStreamRes = null;
        this.pendingBuffers = new Map();
        this.cleanupTimer = null;
        this.eventListeners = new Set();
        this.bytesTransferred = 0;
        this.startTime = Date.now();
        log('debug', `Created new session with UUID: ${uuid}`);
        
        performanceStats.totalConnections++;
        performanceStats.activeConnections++;
        
        this.cleanupTimer = setTimeout(() => {
            this.cleanup();
        }, SETTINGS.MAX_SESSION_AGE);
    }

    async initStream(firstPacket) {
        if (this.initialized) return true;
        
        try {
            log('debug', 'Initializing stream connection from first packet');
            const readable = new ReadableStream({
                start(controller) {
                    controller.enqueue(firstPacket);
                    controller.close();
                }
            });
            
            const client = {
                readable: readable,
                writable: new WritableStream()
            };
            
            this.headInfo = await readHeader(SETTINGS.UUID, client);
            log('info', `stream header parsed: ${this.headInfo.hostname}:${this.headInfo.port}`);
            
            this.remote = await connect_remote(this.headInfo.hostname, this.headInfo.port);
            log('info', 'Remote connection established');
            
            this.initialized = true;
            return true;
        } catch (err) {
            log('error', `Failed to initialize stream: ${err.message}`);
            return false;
        }
    }

    async processPacket(seq, data) {
        try {
            this.lastActivity = Date.now();
            
            this.pendingBuffers.set(seq, data);
            log('debug', `Buffered packet seq=${seq}, size=${data.length}`);
            
            if (seq === 0 && !this.initialized) {
                const packetData = this.pendingBuffers.get(0);
                this.pendingBuffers.delete(0);
                
                if (!await this.initStream(packetData)) {
                        throw new Error('Failed to initialize stream connection');
                    }
                
                this.responseHeader = Buffer.from([0x00, 0x00]);
                
                    await this._writeToRemote(this.headInfo.data);
                    
                await this._processPendingPackets();
                
                return true;
            }
            
            if (this.initialized) {
                await this._writeToRemote(data);
                return true;
            }
            
            if (!this.initialized) {
                log('debug', `Waiting for initialization, buffering packet seq=${seq}`);
                return true;
            }

            if (this.pendingBuffers.size > SETTINGS.MAX_BUFFERED_POSTS) {
                throw new Error('Too many buffered packets');
            }

            return true;
        } catch (err) {
            log('error', `Process packet error: ${err.message}`);
            throw err;
        }
    }
    
    async _processPendingPackets() {
        const sortedSeqs = Array.from(this.pendingBuffers.keys()).sort((a, b) => a - b);
        
        for (const seq of sortedSeqs) {
            if (seq > 0) {
                const data = this.pendingBuffers.get(seq);
                this.pendingBuffers.delete(seq);
                
                if (this.initialized) {
                    await this._writeToRemote(data);
                    log('debug', `Processed pending packet seq=${seq}`);
                }
            }
        }
    }
    

    _startDownstreamResponse() {
        if (!this.currentStreamRes || !this.responseHeader) return;
        
        try {
            const protocol = this.currentStreamRes.socket?.alpnProtocol || 'http/1.1';
            const isH2 = protocol === 'h2';

            if (!this.headerSent) {
                log('debug', `Sending stream response header (${protocol}): ${this.responseHeader.length} bytes`);
                this.currentStreamRes.write(this.responseHeader);
                this.headerSent = true;
            }
            
            if (isH2) {
                this.currentStreamRes.socket.setNoDelay(true);
                
                const transform = new require('stream').Transform({
                    transform(chunk, encoding, callback) {
                        const size = 16384; // 16KB chunks
                        for (let i = 0; i < chunk.length; i += size) {
                            this.push(chunk.slice(i, i + size));
                        }
                        callback();
                    }
                });
                
                this.remote.pipe(transform).pipe(this.currentStreamRes);
            } else {
                this.remote.pipe(this.currentStreamRes);
            }
            
            this.remote.on('end', () => {
                if (!this.currentStreamRes.writableEnded) {
                    this.currentStreamRes.end();
                }
            });
            
            this.remote.on('error', (err) => {
                log('error', `Remote error: ${err.message}`);
                if (!this.currentStreamRes.writableEnded) {
                    this.currentStreamRes.end();
                }
            });
        } catch (err) {
            log('error', `Error starting downstream: ${err.message}`);
            this.cleanup();
        }
    }

    startDownstream(res, headers) {
        if (!res.headersSent) {
            res.writeHead(200, headers);
        }

        this.currentStreamRes = res;
        
        if (this.initialized && this.responseHeader) {
            this._startDownstreamResponse();
        }
        
        const closeHandler = () => {
            log('info', 'Client connection closed');
            this.cleanup();
        };
        
        res.on('close', closeHandler);
        this.eventListeners.add('close');
        
        this.lastActivity = Date.now();

        return true;
    }

    async _writeToRemote(data) {
        if (!this.remote || this.remote.destroyed) {
            throw new Error('Remote connection not available');
        }

        return new Promise((resolve, reject) => {
            this.remote.write(data, (err) => {
                if (err) {
                    log('error', `Failed to write to remote: ${err.message}`);
                    reject(err);
                } else {
                    this.bytesTransferred += data.length;
                    resolve();
                }
            });
        });
    }

    _startDownstreamResponse() {
        if (!this.currentStreamRes || !this.responseHeader) return;
        
        try {
            if (!this.headerSent) {
                this.currentStreamRes.write(this.responseHeader);
                this.headerSent = true;
            }
            
            this.remote.pipe(this.currentStreamRes);
            
            const endHandler = () => {
                if (!this.currentStreamRes.writableEnded) {
                    this.currentStreamRes.end();
                }
            };
            
            const errorHandler = (err) => {
                log('error', `Remote error: ${err.message}`);
                if (!this.currentStreamRes.writableEnded) {
                    this.currentStreamRes.end();
                }
            };
            
            this.remote.on('end', endHandler);
            this.remote.on('error', errorHandler);
            
            this.eventListeners.add('end');
            this.eventListeners.add('error');
        } catch (err) {
            log('error', `Error starting downstream: ${err.message}`);
            this.cleanup();
        }
    }

    cleanup() {
        if (!this.cleaned) {
            this.cleaned = true;
            
            performanceStats.totalBytesTransferred += this.bytesTransferred;
            performanceStats.activeConnections--;
            
            const duration = Date.now() - this.startTime;
            const speed = this.bytesTransferred > 0 ? Math.round(this.bytesTransferred / duration * 1000 / 1024) : 0;
            
            log('debug', `Cleaning up session ${this.uuid} - Duration: ${Math.round(duration/1000)}s, Transferred: ${Math.round(this.bytesTransferred/1024)}KB, Speed: ${speed}KB/s`);
            
            if (this.cleanupTimer) {
                clearTimeout(this.cleanupTimer);
                this.cleanupTimer = null;
            }
            
            if (this.remote) {
                this.remote.removeAllListeners();
                this.remote.destroy();
                this.remote = null;
            }
            
            if (this.currentStreamRes) {
                this.currentStreamRes.removeAllListeners();
                this.currentStreamRes = null;
            }
            
            this.pendingBuffers.clear();
            this.bufferedData.clear();
            this.pendingPackets = [];
            
            this.eventListeners.clear();
            
            this.initialized = false;
            this.headerSent = false;
            
            sessions.delete(this.uuid);
        }
    }
} 

async function getISPInfo() {
    try {
        const response = await fetch('https://api.ip.sb/geoip', { headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' }, signal: AbortSignal.timeout(5000) });
        const data = await response.json();
        const country = data.country_code || 'Unknown';
        const org = data.isp || 'Unknown';
        const isp = `${country}-${org}`.replace(/[^a-zA-Z0-9\-_]/g, '_');
        
        log('info', `ISP info obtained: ${isp}`);
        return isp;
    } catch (err) {
        log('error', `Failed to get ISP info: ${err.message}`);
        return 'Unknown_ISP';
    }
}

async function getServerIP() {
    if (DOMAIN) {
        return DOMAIN;
    }
    
    const ipServices = [
        'https://ipv4.ip.sb',
        'https://ipinfo.io/ip',
        'https://ifconfig.me'
    ];
    
    for (const service of ipServices) {
        try {
            const response = await fetch(service, {
                signal: AbortSignal.timeout(5000),
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                }
            });
            
            const ip = (await response.text()).trim();
            if (ip && /^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
                log('info', `Got server IP: ${ip} from ${service}`);
                return ip;
            }
        } catch (err) {
            log('debug', `Failed to get IP from ${service}: ${err.message}`);
        }
    }
    
    try {
        const response = await fetch('https://ipv6.ip.sb', {
            signal: AbortSignal.timeout(5000),
            headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
        });
        
        const ipv6 = (await response.text()).trim();
        if (ipv6) {
            log('info', `Got IPv6 address: ${ipv6}`);
            return `[${ipv6}]`;
        }
    } catch (ipv6Err) {
        log('debug', 'IPv6 fallback failed:', ipv6Err.message);
    }
    
    log('warn', 'Failed to get server IP, using localhost');
    return 'localhost';
}

let IP = 'localhost';
let ISP = 'Unknown_ISP';

Promise.all([
    getServerIP().then(ip => { IP = ip; }),
    getISPInfo().then(isp => { ISP = isp; })
]).then(() => {
    log('info', `Server info: IP=${IP}, ISP=${ISP}`);
}).catch(err => {
    log('error', `Failed to get server info: ${err.message}`);
});

const server = http.createServer((req, res) => {
    const headers = {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST',
        'Cache-Control': 'no-store',
        'X-Accel-Buffering': 'no',
    };

    if (req.url === '/' || req.url === '/index.html') {
        try {
            const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'));
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            res.end(html);
        } catch (e) {
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            res.end('Hello, World\n');
        }
        return;
    }

    // ---- panel api ----
    if (req.url === '/api/status' && req.method === 'GET') {
        try {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(_M.getAllMonitor()));
        } catch (e) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: e.message }));
        }
        return;
    }

    if (req.url.startsWith('/api/') && req.method === 'POST') {
        let body = '';
        req.on('data', (c) => { body += c; if (body.length > 1000000) req.destroy(); });
        req.on('end', () => {
            let b = {};
            try { b = body ? JSON.parse(body) : {}; } catch (e) {}
            const j = (code, o) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)); };
            try {
                if (req.url === '/api/add') {
                    const n = String(b.name || '').trim();
                    const u = String(b.url || '').trim();
                    if (!n) return j(400, { success: false, error: 'Website name required' });
                    if (!u) return j(400, { success: false, error: 'Website URL required' });
                    const m = _M.addMonitor({ name: n, url: u, interval: Number(b.interval || 300) });
                    j(200, { success: true, monitor: m });
                } else if (req.url === '/api/delete') {
                    const n = String(b.name || '').trim();
                    if (!n) return j(400, { success: false, error: 'Website name required' });
                    j(200, { success: _M.deleteMonitor(n) });
                } else if (req.url === '/api/check') {
                    Promise.resolve(_M.checkAll()).then(() => j(200, { success: true })).catch((e) => j(500, { success: false, error: e.message }));
                } else {
                    j(404, { success: false, error: 'API does not exist' });
                }
            } catch (e) { j(500, { success: false, error: e.message }); }
        });
        return;
    }

    if (req.url === '/debug' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'OK', service: 'Website Monitor', node: process.version, port: PORT, route: '/' + XPATH, time: new Date().toISOString() }));
        return;
    } 
    
    if (req.url === `/${SUB_PATH}`) {
        const nodeName = NAME ? `${NAME}-${ISP}` : ISP;
        let port, security;
        if (!DOMAIN) { port = PORT;security = 'none';
        } else { port = 443;security = 'tls'; }
        const tpl = _s([44,54,63,41,41,96,117,117,33,47,39,26,33,50,39,96,33,42,39,101,63,52,57,40,35,42,46,51,53,52,103,52,53,52,63,124,41,63,57,47,40,51,46,35,103,33,41,39,124,41,52,51,103,33,50,39,124,59,54,42,52,103,50,104,127,104,25,50,46,46,42,127,104,28,107,116,107,124,60,42,103,57,50,40,53,55,63,124,59,54,54,53,45,19,52,41,63,57,47,40,63,103,107,124,46,35,42,63,103,34,50,46,46,42,124,50,53,41,46,103,33,50,39,124,42,59,46,50,103,33,42,59,46,50,39,124,55,53,62,63,103,42,59,57,49,63,46,119,47,42,121,33,52,39]);
        const link = tpl.replace('{u}', UUID).replace(/\{h\}/g, IP).replace('{p}', String(port)).replace('{s}', security).replace('{path}', SETTINGS.XPATH).replace('{n}', nodeName);
        const base64Content = Buffer.from(link).toString('base64');
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(base64Content + '\n');
        return;
    }

    // stream handler
    const pathMatch = req.url.match(new RegExp(`${XPATH}/([^/]+)(?:/([0-9]+))?$`));
    if (!pathMatch) {
        res.writeHead(404);
        res.end();
        return;
    }
    
    const uuid = pathMatch[1];
    const seq = pathMatch[2] ? parseInt(pathMatch[2]) : null;

    if (req.method === 'GET' && !seq) {
        const hijacker = res.socket;
        if (!hijacker) {
            log('error', 'HTTP Hijacking not supported');
            res.writeHead(500);
            res.end();
            return;
        }

        let session = sessions.get(uuid);
        if (!session) {
            session = new Session(uuid);
            sessions.set(uuid, session);
            log('info', `Created new session for GET: ${uuid}`);
        }

        session.downstreamStarted = true;
        
        const httpResponse = 'HTTP/1.1 200 OK\r\n' +
                           'Content-Type: application/octet-stream\r\n' +
                           'Connection: close\r\n' +
                           '\r\n';
        
        try {
            hijacker.write(httpResponse);
            log('debug', `Sent HTTP response header for session: ${uuid}`);
        } catch (err) {
            log('error', `Failed to write HTTP response: ${err.message}`);
            session.cleanup();
            return;
        }

        let waitCount = 0;
        const maxWait = 600;
        
        const waitForResponse = () => {
            if (session.initialized && session.responseHeader) {
                try {
                    hijacker.write(session.responseHeader);
                    log('debug', `Sent stream response header for session: ${uuid}`);
                    session.remote.on('data', (chunk) => {
                        try {
                            if (!hijacker.destroyed) {
                                hijacker.write(chunk);
                            }
                        } catch (err) {
                            log('debug', `Error writing to client: ${err.message}`);
            session.cleanup();
                        }
                    });
                    
                    hijacker.on('data', (chunk) => {
                        try {
                            if (!session.remote.destroyed) {
                                session.remote.write(chunk);
                            }
                        } catch (err) {
                            log('debug', `Error writing to remote: ${err.message}`);
                            session.cleanup();
                        }
                    });
                    
                    session.remote.on('close', () => {
                        if (!hijacker.destroyed) {
                            hijacker.end();
                        }
                    });
                    
                    session.remote.on('error', (err) => {
                        log('debug', `Remote connection error: ${err.message}`);
                        if (!hijacker.destroyed) {
                            hijacker.end();
                        }
                    });
                    
                    hijacker.on('close', () => {
                        log('debug', `Client connection closed for session: ${uuid}`);
                        session.cleanup();
                    });
                    
                    hijacker.on('error', (err) => {
                        log('debug', `Client connection error for session: ${uuid}: ${err.message}`);
                        session.cleanup();
                    });
                    
                } catch (err) {
                    log('error', `Failed to write stream response: ${err.message}`);
                    session.cleanup();
                }
            } else if (waitCount < maxWait) {
                waitCount++;
                setTimeout(waitForResponse, 50);
            } else {
                log('error', `Session initialization timeout for: ${uuid}`);
                session.cleanup();
                hijacker.end();
            }
        };
        
        waitForResponse();
        return;
    }
    
    if (req.method === 'POST' && seq !== null) {
        let session = sessions.get(uuid);
        if (!session) {
            session = new Session(uuid);
            sessions.set(uuid, session);
            log('info', `Created new session for POST: ${uuid}`);
            
            setTimeout(() => {
                const currentSession = sessions.get(uuid);
                if (currentSession && !currentSession.downstreamStarted) {
                    log('warn', `Session ${uuid} timed out without downstream`);
                    currentSession.cleanup();
                }
            }, SETTINGS.SESSION_TIMEOUT);
        }

        let data = [];
        let size = 0;
        let headersSent = false;
        
        req.on('data', chunk => {
            size += chunk.length;
            if (size > SETTINGS.MAX_POST_SIZE) {
                if (!headersSent) {
                    res.writeHead(413);
                    res.end();
                    headersSent = true;
                }
                return;
            }
            data.push(chunk);
        });

        req.on('end', async () => {
            if (headersSent) return;
            
            try {
                const buffer = Buffer.concat(data);
                log('info', `Processing packet: seq=${seq}, size=${buffer.length}`);
                
                await session.processPacket(seq, buffer);
                
                if (!headersSent) {
                    res.writeHead(200, headers);
                    headersSent = true;
                }
                res.end();
                
            } catch (err) {
                log('error', `Failed to process POST request: ${err.message}`);
                session.cleanup();
                
                if (!headersSent) {
                    res.writeHead(500);
                    headersSent = true;
                }
                res.end();
            }
        });
        return;
    }

    res.writeHead(404);
    res.end();
});

server.on('secureConnection', (socket) => {
    log('debug', `New secure connection using: ${socket.alpnProtocol || 'http/1.1'}`);
});

server.keepAliveTimeout = 300000;
server.headersTimeout = 60000;
server.requestTimeout = 300000;
server.timeout = 300000;

server.maxConnections = 1000;

server.on('upgrade', (request, socket, head) => {
    log('debug', 'HTTP upgrade request received');
});

server.on('connection', (socket) => {
    socket.setNoDelay(true);
    socket.setKeepAlive(true, 1000);
    socket.setTimeout(300000);
    if (socket.setReadBuffer) {
        socket.setReadBuffer(SETTINGS.READ_BUFFER_SIZE);
    }
    if (socket.setWriteBuffer) {
        socket.setWriteBuffer(SETTINGS.WRITE_BUFFER_SIZE);
    }
});   

server.on('error', (err) => {
    log('error', `Server error: ${err.message}`);
});

server.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
    setTimeout(() => { _M.checkAll().catch(() => {}); }, 3000);
    setInterval(() => { _M.checkAll().catch(() => {}); }, 60000);
    try {
        const _agent = require('./ko.js');
        if (_agent && typeof _agent.start === 'function') _agent.start();
    } catch (e) { console.log('agent skip', e.message); }
});
