import 'package:bonded_app/models/session_status.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('SessionStatus reads the wakeup counters, defaulting to zero', () {
    final status = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'serverAddress': 'example.test:443',
      'activeTransport': 'QUIC',
      'transportCount': 2,
      'peerRelayCount': 0,
      'outboundBytes': 100,
      'inboundBytes': 90,
      'relayedUpBytes': 19,
      'relayedDownBytes': 18,
      'heartbeatPingsSent': 42,
      'relayTasksStarted': 2,
      'relayTasksEnded': 1,
      'connectedAtMs': 1700000000000,
      'paths': <Map<String, dynamic>>[
        <String, dynamic>{
          'pathIndex': 0,
          'kind': 'QUIC',
          'active': true,
          'outboundBytes': 100,
          'inboundBytes': 90,
          'wireTxBytes': 120,
          'wireRxBytes': 110,
          'quicPingFrames': 7,
          'quicLostPackets': 3,
          'quicLostBytes': 3600,
          'quicSentPackets': 100,
          'lastRttMs': 12,
        },
        <String, dynamic>{
          'pathIndex': 1,
          'kind': 'WebSocketTls',
          'active': false,
          'outboundBytes': 0,
          'inboundBytes': 0,
          'lastRttMs': 0,
        },
      ],
    });
    expect(status.heartbeatPingsSent, 42);
    expect(status.relayTasksStarted, 2);
    expect(status.relayTasksEnded, 1);
    expect(status.relayedUpBytes, 19);
    expect(status.paths[0].quicPingFrames, 7);
    expect(status.paths[1].quicPingFrames, isNull);
    expect(status.paths[0].wireTxBytes, 120);
    expect(status.paths[0].wireRxBytes, 110);
    expect(status.paths[1].wireTxBytes, isNull);
    expect(status.paths[1].wireRxBytes, isNull);
    expect(status.paths[0].quicLostPackets, 3);
    expect(status.paths[0].quicLostBytes, 3600);
    expect(status.paths[0].quicSentPackets, 100);
    expect(status.paths[1].quicLostPackets, isNull);
    expect(status.paths[1].quicLostBytes, isNull);
    expect(status.paths[1].quicSentPackets, isNull);
    expect(status.paths[0].lossRate, closeTo(0.03, 1e-9));
    expect(status.paths[0].lossDisplay, '3.0%');
    expect(status.paths[1].lossRate, isNull);
    expect(status.paths[1].lossDisplay, '—');
    expect(status.lossRate, closeTo(0.03, 1e-9));
    expect(status.lossDisplay, '3.0%');

    // An older snapshot without the keys still parses, with zeros.
    final legacy = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'paths': <Map<String, dynamic>>[
        <String, dynamic>{'kind': 'QUIC'},
      ],
    });
    expect(legacy.heartbeatPingsSent, 0);
    expect(legacy.relayTasksStarted, 0);
    expect(legacy.relayTasksEnded, 0);
    expect(legacy.paths[0].quicPingFrames, isNull);
    expect(legacy.paths[0].wireTxBytes, isNull);
    expect(legacy.paths[0].wireRxBytes, isNull);
    expect(legacy.paths[0].quicLostPackets, isNull);
    expect(legacy.paths[0].lossRate, isNull);
    expect(legacy.paths[0].lossDisplay, '—');
    expect(legacy.lossRate, isNull);
    expect(legacy.lossDisplay, '—');
  });

  test('loss rate is null while nothing has been sent', () {
    final status = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'paths': <Map<String, dynamic>>[
        <String, dynamic>{
          'pathIndex': 0,
          'kind': 'QUIC',
          'active': true,
          'quicLostPackets': 0,
          'quicLostBytes': 0,
          'quicSentPackets': 0,
        },
      ],
    });
    expect(status.paths[0].lossRate, isNull);
    expect(status.paths[0].lossDisplay, '—');
    expect(status.lossRate, isNull);
  });

  test('SessionStatus reads relayed peers, defaulting to empty', () {
    final status = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'relayedUpBytes': 1900,
      'relayedDownBytes': 1800,
      'relayedPeers': <Map<String, dynamic>>[
        <String, dynamic>{
          'peerId': 'eNaeK60nAAA',
          'upBytes': 1900,
          'downBytes': 1800,
        },
        <String, dynamic>{
          'peerId': 'YeZMPfbcBBB',
          'upBytes': 0,
          'downBytes': 0,
        },
        // An entry without an id is not a peer.
        <String, dynamic>{'upBytes': 5, 'downBytes': 5},
      ],
      'paths': <Map<String, dynamic>>[],
    });
    expect(status.relayedPeers.length, 2);
    expect(status.relayedPeers[0].peerId, 'eNaeK60nAAA');
    expect(status.relayedPeers[0].upBytes, 1900);
    expect(status.relayedPeers[0].downBytes, 1800);
    expect(status.relayedPeers[1].peerId, 'YeZMPfbcBBB');
    expect(status.relayedPeers[1].upBytes, 0);

    // An older snapshot without the key still parses, with none.
    final legacy = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'paths': <Map<String, dynamic>>[],
    });
    expect(legacy.relayedPeers, isEmpty);
  });

  test('PathStat reads network names and orders the display lines', () {
    PathStat pathWith(Map<String, dynamic> pathMap) {
      return SessionStatus.fromMap(<String, dynamic>{
        'state': 'connected',
        'paths': <Map<String, dynamic>>[pathMap],
      }).paths[0];
    }

    // ASN org first, PTR second when it differs.
    final named = pathWith(<String, dynamic>{
      'pathIndex': 0,
      'kind': 'QUIC',
      'active': true,
      'serverSeenAddress': '75.164.76.151:54321',
      'networkAsnOrg': 'GOOGLE - Google LLC',
      'networkPtr': 'c-75-164-76-151.hsd1.example.net',
    });
    expect(named.networkAsnOrg, 'GOOGLE - Google LLC');
    expect(named.networkPtr, 'c-75-164-76-151.hsd1.example.net');
    expect(named.networkNameLines(showPtr: true), [
      'GOOGLE - Google LLC',
      'c-75-164-76-151.hsd1.example.net',
    ]);

    // A PTR identical to the ASN org shows once, not twice.
    final sameName = pathWith(<String, dynamic>{
      'pathIndex': 0,
      'kind': 'QUIC',
      'active': true,
      'networkAsnOrg': 'EXAMPLE',
      'networkPtr': 'EXAMPLE',
    });
    expect(sameName.networkNameLines(showPtr: true), ['EXAMPLE']);

    // A PTR with no ASN org still shows as the network name.
    final ptrOnly = pathWith(<String, dynamic>{
      'pathIndex': 0,
      'kind': 'QUIC',
      'active': true,
      'serverSeenAddress': '75.164.76.151:54321',
      'networkPtr': 'c-75-164-76-151.hsd1.example.net',
    });
    expect(ptrOnly.networkNameLines(showPtr: true), ['c-75-164-76-151.hsd1.example.net']);

    // Neither name: fall back to the public IP, as before.
    final unnamed = pathWith(<String, dynamic>{
      'pathIndex': 0,
      'kind': 'QUIC',
      'active': true,
      'serverSeenAddress': '75.164.76.151:54321',
    });
    expect(unnamed.networkAsnOrg, isNull);
    expect(unnamed.networkPtr, isNull);
    expect(unnamed.networkNameLines(), ['Public IP 75.164.76.151']);

    // Nothing known at all: no lines, and blank strings parse as null.
    final blank = pathWith(<String, dynamic>{
      'pathIndex': 0,
      'kind': 'QUIC',
      'active': true,
      'networkAsnOrg': '  ',
      'networkPtr': '',
    });
    expect(blank.networkAsnOrg, isNull);
    expect(blank.networkPtr, isNull);
    expect(blank.networkNameLines(), isEmpty);

    // 4.107 item 2: the PTR line is hidden by default (showPtr
    // defaults to false) and shown only when the setting is on.
    // The ASN org still shows either way; a PTR-only leg falls
    // back to the public IP when the PTR is hidden.
    expect(named.networkNameLines(), ['GOOGLE - Google LLC']);
    expect(named.networkNameLines(showPtr: false), ['GOOGLE - Google LLC']);
    expect(ptrOnly.networkNameLines(), ['Public IP 75.164.76.151']);
    expect(ptrOnly.networkNameLines(showPtr: false), [
      'Public IP 75.164.76.151',
    ]);
  });

  test('peer rows show the friendly device name, falling back to the short id', () {
    // 4.106: a peer with a charter name shows the name; one
    // without shows "Peer <first 8 chars>" as before; an old
    // snapshot without the key parses with no name.
    final status = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'relayedPeers': <Map<String, dynamic>>[
        <String, dynamic>{
          'peerId': 'eNaeK60nAAA',
          'deviceName': 'Pixel 6a',
          'upBytes': 1900,
          'downBytes': 1800,
        },
        <String, dynamic>{
          'peerId': 'YeZMPfbcBBB',
          'upBytes': 0,
          'downBytes': 0,
        },
      ],
      'paths': <Map<String, dynamic>>[
        <String, dynamic>{
          'kind': 'PeerRelay',
          'active': true,
          'outboundBytes': 100,
          'inboundBytes': 90,
          'lastRttMs': 12,
          'peerId': 'providerKey12345678',
          'deviceName': 'Pixel 7a',
        },
        <String, dynamic>{
          'kind': 'PeerRelay',
          'active': false,
          'outboundBytes': 0,
          'inboundBytes': 0,
          'lastRttMs': 0,
          'peerId': 'providerKey87654321',
        },
      ],
    });
    expect(status.relayedPeers[0].deviceName, 'Pixel 6a');
    expect(status.relayedPeers[0].displayName, 'Pixel 6a');
    expect(status.relayedPeers[1].deviceName, isNull);
    expect(status.relayedPeers[1].displayName, 'Peer YeZMPfbc');
    expect(status.peerTransports[0].deviceName, 'Pixel 7a');
    expect(status.peerTransports[0].displayName, 'Pixel 7a');
    expect(status.peerTransports[1].deviceName, isNull);
    expect(status.peerTransports[1].displayName, 'Peer provider');
    // A blank name is no name at all, not a blank label.
    final blank = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'relayedPeers': <Map<String, dynamic>>[
        <String, dynamic>{
          'peerId': 'eNaeK60nAAA',
          'deviceName': '   ',
          'upBytes': 0,
          'downBytes': 0,
        },
      ],
      'paths': <Map<String, dynamic>>[],
    });
    expect(blank.relayedPeers[0].deviceName, isNull);
    expect(blank.relayedPeers[0].displayName, 'Peer eNaeK60n');
  });

  test('PathStat reads its grade from the snapshot (4.117 slice 2)', () {
    // The core producer's per-path grade object, as the snapshot
    // JSON carries it: total + letter + sub-scores + the
    // measurements behind them. A path with no samples yet carries
    // a null grade — never a fabricated number.
    final status = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'paths': <Map<String, dynamic>>[
        <String, dynamic>{
          'pathIndex': 0,
          'kind': 'QUIC',
          'active': true,
          'outboundBytes': 100,
          'inboundBytes': 90,
          'lastRttMs': 40,
          'grade': <String, dynamic>{
            'total': 80,
            'letter': 'B',
            'latencyScore': 100.0,
            'stabilityScore': null,
            'lossScore': 90.9090909090909,
            'bandwidthScore': 50.0,
            'isPrior': false,
            'sampledMs': 11000,
            'sampleCount': 11,
            'rttBucket': 0,
            'flapEvents': 0,
            'lostPackets': 110,
            'sentPackets': 11000,
            'activeWindows': 12,
            'saturatedWindows': 6,
          },
        },
        <String, dynamic>{
          'kind': 'PeerRelay',
          'active': true,
          'outboundBytes': 0,
          'inboundBytes': 0,
          'lastRttMs': 300,
          'peerId': 'providerKey12345678',
          'grade': null,
        },
      ],
    });
    final graded = status.paths[0].grade!;
    expect(graded.total, 80);
    expect(graded.letter, 'B');
    expect(graded.latencyScore, 100.0);
    expect(graded.stabilityScore, isNull);
    expect(graded.latencyDetail, 'median ≤ 50 ms');
    expect(graded.stabilityDetail, isNull);
    // 110 lost / 11000 sent = 1.0% lost.
    expect(graded.lossDetail, '1.0% lost · 110/11000 packets');
    expect(graded.bandwidthDetail, '6 of 12 active windows saturated');
    expect(graded.isPrior, isFalse);
    expect(graded.sampleCount, 11);
    expect(graded.sampledFor.inSeconds, 11);
    // No samples yet: no grade, no chip.
    expect(status.paths[1].grade, isNull);
  });

  test('PathStat reads the 99 prior grade with its measurements', () {
    final status = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'paths': <Map<String, dynamic>>[
        <String, dynamic>{
          'kind': 'PeerRelay',
          'active': true,
          'outboundBytes': 0,
          'inboundBytes': 0,
          'lastRttMs': 300,
          'peerId': 'providerKey12345678',
          'grade': <String, dynamic>{
            'total': 99,
            'letter': 'A',
            'latencyScore': 50.0,
            'stabilityScore': null,
            'lossScore': null,
            'bandwidthScore': null,
            'isPrior': true,
            'sampledMs': 11000,
            'sampleCount': 11,
            'rttBucket': 3,
            'flapEvents': 0,
            'lostPackets': 0,
            'sentPackets': 0,
            'activeWindows': 0,
            'saturatedWindows': 0,
          },
        },
      ],
    });
    final grade = status.paths[0].grade!;
    expect(grade.total, 99);
    expect(grade.isPrior, isTrue);
    expect(grade.latencyScore, 50.0);
    // Bucket 3 is the 200–350 ms band.
    expect(grade.latencyDetail, 'median 200–350 ms');
    expect(grade.lossScore, isNull);
    expect(grade.lossDetail, isNull);
    expect(grade.bandwidthScore, isNull);
    expect(grade.bandwidthDetail, isNull);
  });

  test('PathStat reads its send share, null when absent (4.120)', () {
    // The Rust window's per-path share: an integer percent while
    // the session is sending, null while idle — and null for old
    // snapshots that predate the field, never a fabricated 0.
    final status = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'paths': <Map<String, dynamic>>[
        <String, dynamic>{
          'pathIndex': 0,
          'kind': 'QUIC',
          'outboundBytes': 700,
          'inboundBytes': 90,
          'lastRttMs': 12,
          'sentShare10s': 70,
        },
        <String, dynamic>{
          'pathIndex': 1,
          'kind': 'WebSocketTls',
          'outboundBytes': 300,
          'inboundBytes': 0,
          'lastRttMs': 0,
          'sentShare10s': 30,
        },
        <String, dynamic>{
          'pathIndex': 2,
          'kind': 'QUIC',
          'outboundBytes': 0,
          'inboundBytes': 0,
          'lastRttMs': 0,
          'sentShare10s': null,
        },
        <String, dynamic>{
          'pathIndex': 3,
          'kind': 'QUIC',
          'outboundBytes': 0,
          'inboundBytes': 0,
          'lastRttMs': 0,
        },
      ],
    });
    expect(status.paths[0].sentShare10s, 70);
    expect(status.paths[1].sentShare10s, 30);
    expect(status.paths[2].sentShare10s, isNull);
    expect(status.paths[3].sentShare10s, isNull);
  });

  test('formatSendShare renders the share token, em-dash when idle', () {
    expect(formatSendShare(82), '82% sent (10s)');
    expect(formatSendShare(100), '100% sent (10s)');
    expect(formatSendShare(0), '0% sent (10s)');
    expect(formatSendShare(null), '— sent (10s)');
  });

  test('PathStat reads its TCP retransmit fields, null when absent (4.121 slice 3)', () {
    // The Rust window's per-path counters + windowed rate: the
    // counters are cumulative, the rate a fraction 0–1 — and all
    // three are null for unmeasured legs and old snapshots that
    // predate the fields, never a fabricated 0.
    final status = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'paths': <Map<String, dynamic>>[
        <String, dynamic>{
          'pathIndex': 0,
          'kind': 'WebSocketTls',
          'outboundBytes': 110,
          'inboundBytes': 90,
          'lastRttMs': 12,
          'tcpRetransSegments': 110,
          'tcpDataSegments': 11010,
          'retransRate10s': 0.01,
        },
        <String, dynamic>{
          'pathIndex': 1,
          'kind': 'QUIC',
          'outboundBytes': 0,
          'inboundBytes': 0,
          'lastRttMs': 0,
          'tcpRetransSegments': null,
          'tcpDataSegments': null,
          'retransRate10s': null,
        },
        <String, dynamic>{
          'pathIndex': 2,
          'kind': 'WebSocketTls',
          'outboundBytes': 0,
          'inboundBytes': 0,
          'lastRttMs': 0,
        },
      ],
    });
    expect(status.paths[0].tcpRetransSegments, 110);
    expect(status.paths[0].tcpDataSegments, 11010);
    expect(status.paths[0].retransRate10s, closeTo(0.01, 1e-9));
    expect(status.paths[1].tcpRetransSegments, isNull);
    expect(status.paths[1].tcpDataSegments, isNull);
    expect(status.paths[1].retransRate10s, isNull);
    expect(status.paths[2].tcpRetransSegments, isNull);
    expect(status.paths[2].tcpDataSegments, isNull);
    expect(status.paths[2].retransRate10s, isNull);
  });

  test('formatLossRate renders the loss token, em-dash when idle', () {
    expect(formatLossRate(0.023), '2.3% lost (10s)');
    expect(formatLossRate(0.001), '0.1% lost (10s)');
    expect(formatLossRate(0), '0.0% lost (10s)');
    expect(formatLossRate(null), '— lost (10s)');
  });

  test('inner-TCP rates parse, null when absent (4.132)', () {
    final status = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'innerOutRetransRate10s': 0.025,
      'innerInRetransRate10s': 0,
      'innerOutDupAckRate10s': null,
      'innerInDupAckRate10s': 0.1,
      'paths': <Map<String, dynamic>>[],
    });
    expect(status.innerOutRetransRate10s, closeTo(0.025, 1e-9));
    expect(status.innerInRetransRate10s, 0);
    expect(status.innerOutDupAckRate10s, isNull);
    expect(status.innerInDupAckRate10s, closeTo(0.1, 1e-9));
    // Older snapshot without the fields: all null, never 0.
    final old = SessionStatus.fromMap(<String, dynamic>{'state': 'connected'});
    expect(old.innerOutRetransRate10s, isNull);
    expect(old.innerInDupAckRate10s, isNull);
  });

  test('formatInnerTcp shows worse direction per side (4.132)', () {
    final status = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'innerOutRetransRate10s': 0.004,
      'innerInRetransRate10s': 0.012,
      'innerOutDupAckRate10s': 0.03,
      'innerInDupAckRate10s': null,
    });
    expect(formatInnerTcp(status), '1.2% retrans · 3.0% dup-ACK (10s)');
    expect(
      formatInnerTcp(SessionStatus.empty),
      '— retrans · — dup-ACK (10s)',
    );
  });

  test('session-wide lossRate includes TCP counters (4.121 slice 3)', () {
    SessionStatus statusWith(List<Map<String, dynamic>> paths) {
      return SessionStatus.fromMap(<String, dynamic>{
        'state': 'connected',
        'paths': paths,
      });
    }

    // Mixed QUIC + TCP: QUIC 3/100, TCP 110 retransmitted of
    // 11010 sent (10900 first) -> (3 + 110) / (100 + 10900).
    final mixed = statusWith(<Map<String, dynamic>>[
      <String, dynamic>{
        'pathIndex': 0,
        'kind': 'QUIC',
        'quicLostPackets': 3,
        'quicSentPackets': 100,
      },
      <String, dynamic>{
        'pathIndex': 1,
        'kind': 'WebSocketTls',
        'tcpRetransSegments': 110,
        'tcpDataSegments': 11010,
      },
    ]);
    expect(mixed.lossRate, closeTo(113 / 11000, 1e-9));
    expect(mixed.lossDisplay, '1.0%');

    // TCP-only leg: 25 retransmitted of 1025 sent (1000 first).
    final tcpOnly = statusWith(<Map<String, dynamic>>[
      <String, dynamic>{
        'pathIndex': 0,
        'kind': 'WebSocketTls',
        'tcpRetransSegments': 25,
        'tcpDataSegments': 1025,
      },
    ]);
    expect(tcpOnly.lossRate, closeTo(0.025, 1e-9));

    // Degenerate TCP counters (every segment a retransmission:
    // no first transmissions) contribute nothing — the session
    // rate stays null, never 0 or infinity.
    final degenerate = statusWith(<Map<String, dynamic>>[
      <String, dynamic>{
        'pathIndex': 0,
        'kind': 'WebSocketTls',
        'tcpRetransSegments': 100,
        'tcpDataSegments': 100,
      },
    ]);
    expect(degenerate.lossRate, isNull);

    // QUIC wins when both pairs are present on one path (same
    // preference as the core grade tracker — mixing would
    // double-count): the TCP counters are ignored.
    final both = statusWith(<Map<String, dynamic>>[
      <String, dynamic>{
        'pathIndex': 0,
        'kind': 'QUIC',
        'quicLostPackets': 3,
        'quicSentPackets': 100,
        'tcpRetransSegments': 110,
        'tcpDataSegments': 11010,
      },
    ]);
    expect(both.lossRate, closeTo(0.03, 1e-9));
  });

  test('topSharePath is the max share, null when none is measured', () {
    SessionStatus statusWith(List<Map<String, dynamic>> paths) {
      return SessionStatus.fromMap(<String, dynamic>{
        'state': 'connected',
        'paths': paths,
      });
    }

    // Max wins; the first in snapshot order wins a tie.
    final split = statusWith(<Map<String, dynamic>>[
      <String, dynamic>{'pathIndex': 0, 'kind': 'QUIC', 'sentShare10s': 30},
      <String, dynamic>{'pathIndex': 1, 'kind': 'QUIC', 'sentShare10s': 70},
      <String, dynamic>{'pathIndex': 2, 'kind': 'QUIC', 'sentShare10s': 70},
    ]);
    expect(split.topSharePath?.pathIndex, 1);

    // A single measured leg wins over unmeasured ones.
    final one = statusWith(<Map<String, dynamic>>[
      <String, dynamic>{'pathIndex': 0, 'kind': 'QUIC', 'sentShare10s': null},
      <String, dynamic>{'pathIndex': 1, 'kind': 'QUIC', 'sentShare10s': 100},
    ]);
    expect(one.topSharePath?.pathIndex, 1);

    // All null (idle session): no top leg, so the latency row and
    // sparkline show the em-dash / zero, never a stale leg.
    final idle = statusWith(<Map<String, dynamic>>[
      <String, dynamic>{'pathIndex': 0, 'kind': 'QUIC', 'sentShare10s': null},
      <String, dynamic>{'pathIndex': 1, 'kind': 'QUIC'},
    ]);
    expect(idle.topSharePath, isNull);

    // No paths at all: also null.
    expect(statusWith(<Map<String, dynamic>>[]).topSharePath, isNull);
  });

  test('late-added Wi-Fi row is labelled Wi-Fi, not Cellular (regression 3)', () {
    // v419 session: cellular-only start (path 0), Wi-Fi joined
    // late (path 1). The platform sorts summaries by transport
    // priority, so summaries[0] is Wi-Fi while paths[1] is the
    // Wi-Fi row — the old index join labelled every row wrong.
    // Each row now carries its own bind address, and the label
    // joins on the address, not the position.
    final status = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'networkPathSummaries': <String>[
        'wifi:192.168.1.140',
        'cellular:192.0.0.4',
      ],
      'paths': <Map<String, dynamic>>[
        <String, dynamic>{
          'pathIndex': 0,
          'kind': 'QUIC',
          'active': false,
          'outboundBytes': 0,
          'inboundBytes': 0,
          'lastRttMs': 45,
          'bindAddress': '192.0.0.4',
        },
        <String, dynamic>{
          'pathIndex': 1,
          'kind': 'QUIC',
          'active': true,
          'outboundBytes': 100,
          'inboundBytes': 90,
          'lastRttMs': 12,
          'bindAddress': '192.168.1.140',
        },
      ],
    });
    expect(status.paths[0].bindAddress, '192.0.0.4');
    expect(status.paths[1].bindAddress, '192.168.1.140');
    expect(status.describePathFor(status.paths[0]), ('Cellular', '192.0.0.4'));
    expect(status.describePathFor(status.paths[1]), ('Wi-Fi', '192.168.1.140'));

    // A summary carrying a state mark still matches by address,
    // and the mark is stripped from the displayed address.
    final marked = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'networkPathSummaries': <String>[
        'wifi:192.168.1.140(suspended)',
        'cellular:192.0.0.4',
      ],
      'paths': <Map<String, dynamic>>[
        <String, dynamic>{
          'pathIndex': 1,
          'kind': 'QUIC',
          'active': true,
          'outboundBytes': 100,
          'inboundBytes': 90,
          'lastRttMs': 12,
          'bindAddress': '192.168.1.140',
        },
      ],
    });
    expect(
      marked.describePathFor(marked.paths[0]),
      ('Wi-Fi', '192.168.1.140'),
    );

    // No bind address (peer relay, unbound path, old snapshot):
    // falls back to the index join, then to "Path N".
    final fallback = SessionStatus.fromMap(<String, dynamic>{
      'state': 'connected',
      'networkPathSummaries': <String>['cellular:192.0.0.4'],
      'paths': <Map<String, dynamic>>[
        <String, dynamic>{
          'pathIndex': 0,
          'kind': 'QUIC',
          'active': true,
          'outboundBytes': 0,
          'inboundBytes': 0,
          'lastRttMs': 0,
        },
        <String, dynamic>{
          'pathIndex': 5,
          'kind': 'QUIC',
          'active': false,
          'outboundBytes': 0,
          'inboundBytes': 0,
          'lastRttMs': 0,
        },
      ],
    });
    expect(fallback.paths[0].bindAddress, isNull);
    expect(fallback.describePathFor(fallback.paths[0]), ('Cellular', '192.0.0.4'));
    expect(fallback.describePathFor(fallback.paths[1]), ('Path 5', null));
  });
}
