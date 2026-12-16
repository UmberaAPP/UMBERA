#!/usr/bin/env python3
"""ainject.py <grpc port> <wav> : feeds a WAV into an Android emulator microphone in real time."""
import os, sys, time, wave
sys.path.insert(0, os.path.expanduser("~/leak1312"))
import grpc, emulator_controller_pb2 as pb, emulator_controller_pb2_grpc as rpc
port, path = sys.argv[1], sys.argv[2]
w = wave.open(path); data = w.readframes(w.getnframes()); w.close()
fmt = pb.AudioFormat(samplingRate=48000, channels=pb.AudioFormat.Mono, format=pb.AudioFormat.AUD_FMT_S16)
def packets():
    step = 960 * 2
    t0 = time.time(); print("START %.3f" % t0, flush=True)
    for i in range(0, len(data), step):
        d = t0 + i / 96000 - 0.06 - time.time()
        if d > 0: time.sleep(d)
        yield pb.AudioPacket(format=fmt, timestamp=int((t0 + i / 96000) * 1e6), audio=data[i:i + step])
    print("END %.3f" % time.time(), flush=True)
rpc.EmulatorControllerStub(grpc.insecure_channel("127.0.0.1:" + port)).injectAudio(packets(), timeout=200)
print("DONE %.3f" % time.time(), flush=True)
