// Posts the first input channel to the page, for static/voice-stream.js.
class PcmTap extends AudioWorkletProcessor {
  process(inputs) {
    const channel = inputs[0][0];
    if (channel) this.port.postMessage(channel.slice());
    return true;
  }
}
registerProcessor('pcm-tap', PcmTap);
