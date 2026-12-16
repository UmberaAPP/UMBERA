// Test-bench only: replaces the microphone samples of an app running in the iOS simulator with a WAV file.
#include <AudioToolbox/AudioToolbox.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

static int16_t *wav; static long wavLen; static double pos; static int active; static unsigned long calls;
static double now(void) { struct timeval t; gettimeofday(&t, 0); return t.tv_sec + t.tv_usec / 1e6; }
static void logf_(const char *what, double rate, int flags) {
    FILE *f = fopen(getenv("LEAK_LOG") ? getenv("LEAK_LOG") : "/tmp/mic_inject.log", "a");
    if (f) { fprintf(f, "%.3f %s rate=%.0f flags=%d pid=%d\n", now(), what, rate, flags, getpid()); fclose(f); }
}
static void load(const char *path) {
    FILE *f = fopen(path, "rb"); if (!f) return;
    unsigned char h[12]; if (fread(h, 1, 12, f) != 12) { fclose(f); return; }
    for (;;) {
        unsigned char c[8]; if (fread(c, 1, 8, f) != 8) break;
        uint32_t n = c[4] | c[5] << 8 | c[6] << 16 | (uint32_t)c[7] << 24;
        if (!memcmp(c, "data", 4)) { wav = malloc(n); wavLen = fread(wav, 1, n, f) / 2; break; }
        fseek(f, n + (n & 1), SEEK_CUR);
    }
    fclose(f);
}
static OSStatus render(AudioUnit u, AudioUnitRenderActionFlags *fl, const AudioTimeStamp *ts, UInt32 bus, UInt32 frames, AudioBufferList *io) {
    OSStatus r = AudioUnitRender(u, fl, ts, bus, frames, io);
    if (bus != 1 || !io) return r;
    AudioStreamBasicDescription d; UInt32 sz = sizeof d;
    if (AudioUnitGetProperty(u, kAudioUnitProperty_StreamFormat, kAudioUnitScope_Output, 1, &d, &sz)) return r;
    const char *ctl = getenv("LEAK_CTRL");
    if (calls++ % 5 == 0 && ctl && access(ctl, F_OK) == 0) {
        char p[1024] = {0}; FILE *f = fopen(ctl, "r");
        if (f) { if (fgets(p, sizeof p, f)) p[strcspn(p, "\n")] = 0; fclose(f); }
        unlink(ctl);
        if (wav) { free(wav); wav = 0; }
        load(p); pos = 0; active = wav != 0;
        logf_(active ? "START" : "LOADFAIL", d.mSampleRate, d.mFormatFlags);
    }
    if (calls == 1) logf_("FIRST_RENDER", d.mSampleRate, d.mFormatFlags);
    int flt = d.mFormatFlags & kAudioFormatFlagIsFloat;
    double step = 48000.0 / d.mSampleRate;
    for (UInt32 i = 0; i < frames; i++) {
        double v = 0;
        if (active && (long)pos < wavLen) v = wav[(long)pos] / 32768.0;
        for (UInt32 b = 0; b < io->mNumberBuffers; b++) {
            UInt32 ch = io->mBuffers[b].mNumberChannels;
            for (UInt32 c = 0; c < ch; c++) {
                if (flt) ((float *)io->mBuffers[b].mData)[i * ch + c] = (float)v;
                else ((int16_t *)io->mBuffers[b].mData)[i * ch + c] = (int16_t)(v * 32767);
            }
        }
        if (active) pos += step;
    }
    if (active && (long)pos >= wavLen) { active = 0; logf_("END", d.mSampleRate, 0); }
    return 0;
}
// Receiving side: level of what the app is about to play, every 0.25 s (proof that speech arrives, and its delay).
typedef struct { AURenderCallback cb; void *ref; } Hook; static double sumSq, winStart; static long winN;
static OSStatus playback(void *ref, AudioUnitRenderActionFlags *fl, const AudioTimeStamp *ts, UInt32 bus, UInt32 frames, AudioBufferList *io) {
    Hook *h = ref;
    OSStatus r = h->cb(h->ref, fl, ts, bus, frames, io);
    if (r || !io || !io->mNumberBuffers) return r;
    if (!winStart) winStart = now();
    // WebRTC plays 16-bit mono
    const int16_t *d = io->mBuffers[0].mData; long n = io->mBuffers[0].mDataByteSize / 2;
    for (long i = 0; i < n; i++) sumSq += (double)d[i] * d[i];
    winN += n;
    if (now() - winStart >= 0.25 && winN) {
        FILE *f = fopen(getenv("LEAK_LOG") ? getenv("LEAK_LOG") : "/tmp/mic_inject.log", "a");
        if (f) { fprintf(f, "%.3f OUT %.1f\n", winStart, 10 * __builtin_log10(sumSq / winN / (32768.0 * 32768.0) + 1e-10)); fclose(f); }
        sumSq = 0; winN = 0; winStart = now();
    }
    return r;
}
static OSStatus setprop(AudioUnit u, AudioUnitPropertyID id, AudioUnitScope scope, AudioUnitElement el, const void *data, UInt32 size) {
    if (id == kAudioUnitProperty_SetRenderCallback && el == 0 && data && size == sizeof(AURenderCallbackStruct)) {
        AURenderCallbackStruct c = *(const AURenderCallbackStruct *)data;
        AudioComponentDescription d;
        if (c.inputProc && !AudioComponentGetDescription(AudioComponentInstanceGetComponent(u), &d) && d.componentSubType == kAudioUnitSubType_VoiceProcessingIO) {
            Hook *h = malloc(sizeof *h); h->cb = c.inputProc; h->ref = c.inputProcRefCon;
            c.inputProc = playback; c.inputProcRefCon = h;
            return AudioUnitSetProperty(u, id, scope, el, &c, size);
        }
    }
    return AudioUnitSetProperty(u, id, scope, el, data, size);
}
__attribute__((used, section("__DATA,__interpose"))) static struct { const void *n, *o; } hook2 = { (const void *)setprop, (const void *)AudioUnitSetProperty };
__attribute__((used, section("__DATA,__interpose"))) static struct { const void *n, *o; } hook = { (const void *)render, (const void *)AudioUnitRender };
