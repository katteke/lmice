// Voice page: transient recording and editable text; no agent or command is run.
    const voice = { draft: "", lang: "auto", ready: null, status: "Checking transcription…", token: 0, stream: null, context: null, processor: null, chunks: [], frames: 0, rate: 0, recording: false, pending: false, busy: false, timer: 0 };
    function voiceWav(chunks, rate) {
      const length = chunks.reduce((n, c) => n + c.length, 0), input = new Float32Array(length);
      let offset = 0;
      for (const chunk of chunks) { input.set(chunk, offset); offset += chunk.length; }
      const count = Math.min(960000, Math.floor(length * 16000 / rate));
      const buffer = new ArrayBuffer(44 + count * 2), view = new DataView(buffer);
      const str = (at, s) => { for (let i = 0; i < s.length; i++) view.setUint8(at + i, s.charCodeAt(i)); };
      str(0, "RIFF"); view.setUint32(4, 36 + count * 2, true); str(8, "WAVE"); str(12, "fmt ");
      view.setUint32(16, 16, true); view.setUint16(20, 1, true); view.setUint16(22, 1, true);
      view.setUint32(24, 16000, true); view.setUint32(28, 32000, true); view.setUint16(32, 2, true); view.setUint16(34, 16, true);
      str(36, "data"); view.setUint32(40, count * 2, true);
      // Average each source interval when downsampling, to avoid aliasing.
      for (let i = 0; i < count; i++) {
        const start = i * rate / 16000, end = (i + 1) * rate / 16000;
        let sum = 0, weight = 0;
        for (let j = Math.floor(start); j < Math.ceil(end) && j < length; j++) {
          const w = Math.min(end, j + 1) - Math.max(start, j);
          if (w > 0) { sum += input[j] * w; weight += w; }
        }
        const v = Math.max(-1, Math.min(1, weight ? sum / weight : 0));
        view.setInt16(44 + 2 * i, v < 0 ? Math.round(v * 32768) : Math.round(v * 32767), true);
      }
      return buffer;
    }
    function voicePaint() {
      if (state.tab !== "voice" || !$('voiceStatus')) return;
      $('voiceStatus').textContent = voice.status;
      $('voiceRecord').disabled = voice.recording || voice.pending || voice.busy || voice.ready !== true;
      $('voiceStop').disabled = !voice.recording;
      $('voiceDiscard').disabled = !voice.recording && !voice.pending;
      $('voiceTime').textContent = voice.recording ? `${Math.floor(voice.frames / voice.rate)} / 60 sec` : "Up to 60 seconds";
    }
    function voiceDiscard(message = "Recording discarded.") {
      voice.token++;
      clearInterval(voice.timer); voice.timer = 0;
      voice.processor?.disconnect();
      voice.stream?.getTracks().forEach((track) => track.stop());
      if (voice.context) voice.context.close().catch(() => {});
      voice.stream = null; voice.context = null; voice.processor = null;
      voice.chunks = []; voice.frames = 0; voice.recording = false; voice.pending = false;
      voice.status = message; voicePaint();
    }
    // voice-error:begin (read by pagefixes_test.go through node)
    function voiceErrorText(error) {
      const status = error?.status;
      const msg = String(error?.message || "").trim();
      if (status === 403) {
        return `Transcription unavailable (403): ${msg || "sign in with your account to use voice transcription"}. You can still type or use your device’s dictation.`;
      }
      if (msg) {
        return `Transcription error${status ? ` (${status})` : ""}: ${msg}. You can still type or use your device’s dictation.`;
      }
      return "Could not reach transcription. You can still type or use your device’s dictation.";
    }
    // voice-error:end
    async function checkVoice() {
      try {
        const result = await api('/v1/voice');
        voice.ready = result.ready === true;
        if (!voice.recording && !voice.pending && !voice.busy) voice.status = voice.ready ? "Ready to transcribe." : "Transcription is unavailable. You can still type or use your device’s dictation.";
      } catch (error) {
        voice.ready = false;
        if (!voice.recording && !voice.pending && !voice.busy) voice.status = voiceErrorText(error);
      }
      voicePaint();
    }
    async function voiceStart() {
      if (voice.recording || voice.pending || voice.busy || voice.ready !== true) return;
      if (!navigator.mediaDevices?.getUserMedia || !(window.AudioContext || window.webkitAudioContext)) {
        voice.status = "Microphone is unavailable. Use a secure connection or your device’s dictation."; voicePaint(); return;
      }
      const token = ++voice.token;
      voice.pending = true; voice.status = "Waiting for microphone permission…"; voicePaint();
      try {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1 }, video: false });
        if (token !== voice.token || state.tab !== "voice" || document.hidden) { stream.getTracks().forEach((t) => t.stop()); return; }
        voice.stream = stream;
        const ctx = new (window.AudioContext || window.webkitAudioContext)(); voice.context = ctx;
        await ctx.resume();
        if (token !== voice.token) return;
        if (state.tab !== "voice" || document.hidden) { voiceDiscard(); return; }
        const source = ctx.createMediaStreamSource(stream), processor = ctx.createScriptProcessor(4096, 1, 1);
        voice.processor = processor; voice.rate = ctx.sampleRate; voice.chunks = []; voice.frames = 0;
        processor.onaudioprocess = (event) => {
          if (!voice.recording) return;
          const data = event.inputBuffer.getChannelData(0), left = Math.max(0, Math.floor(voice.rate * 60) - voice.frames);
          if (left) { const chunk = data.slice(0, left); voice.chunks.push(chunk); voice.frames += chunk.length; }
          if (voice.frames >= Math.floor(voice.rate * 60)) voiceStop();
        };
        source.connect(processor); processor.connect(ctx.destination);
        voice.pending = false; voice.recording = true; voice.status = "Recording. Stop to transcribe, or discard.";
        voice.timer = setInterval(voicePaint, 250); voicePaint();
      } catch (error) {
        if (token !== voice.token) return;
        voiceDiscard(`Microphone could not start: ${error.message || 'check permission'}. You can still type.`);
      }
    }
    async function voiceStop() {
      if (!voice.recording) return;
      const chunks = voice.chunks, rate = voice.rate;
      voiceDiscard("Transcribing…");
      const requestToken = voice.token;
      if (!chunks.length) { voice.status = "No audio was recorded. Try again."; voicePaint(); return; }
      voice.busy = true; voicePaint();
      try {
        const data = voiceWav(chunks, rate);
        const result = await api(`/v1/voice?lang=${encodeURIComponent(voice.lang)}`, { method: "POST", headers: { "Content-Type": "audio/wav" }, body: data });
        if (requestToken !== voice.token) return;
        const text = typeof result.text === "string" ? result.text.trim() : "";
        if (text) voice.draft += (voice.draft.trim() ? "\n" : "") + text;
        if ($('voiceText')) $('voiceText').value = voice.draft;
        voice.status = text ? "Transcription ready to edit." : "No speech was found. Try again or type below.";
      } catch (error) {
        if (requestToken === voice.token) voice.status = `Transcription failed: ${error.message}. You can still type below.`;
      } finally { voice.busy = false; voicePaint(); }
    }
    function renderVoice() {
      if ($('voicePage')) { voicePaint(); return; }
      $('meta').textContent = ''; $('cards').innerHTML = ''; $('verdict').style.display = 'none'; $('hostDevice').style.display = 'none';
      $('view').innerHTML = `<section id="voicePage" class="voice-page"><div class="voice-recorder"><div><strong>Record a note</strong><p class="muted">The microphone starts only when you choose Record.</p></div><div class="voice-controls"><button id="voiceRecord" type="button">Record</button><button id="voiceStop" type="button" disabled>Stop &amp; transcribe</button><button id="voiceDiscard" type="button" disabled>Discard</button><span id="voiceTime" class="muted">Up to 60 seconds</span></div><p id="voiceStatus" role="status" aria-live="polite"></p><label for="voiceLang">Language</label> <select id="voiceLang"><option value="auto">Detect automatically</option><option value="en">English</option><option value="nl">Dutch</option></select></div><div class="voice-editor"><label for="voiceText"><strong>Your text</strong></label><p class="muted">Edit here, or use your keyboard’s dictation. Text stays in this browser tab until you reload or close it.</p><textarea id="voiceText" rows="9" placeholder="Your words appear here"></textarea><div class="voice-controls"><button id="voiceCopy" type="button">Copy text</button><button id="voiceListen" type="button">Listen aloud</button><button id="voiceClear" type="button">Clear</button></div><p class="muted">To use it in Windows Terminal, copy the text and paste it into the terminal. Review it before pressing Enter.</p></div></section>`;
      $('voiceText').value = voice.draft; $('voiceLang').value = voice.lang;
      $('voiceText').addEventListener('input', (e) => { voice.draft = e.target.value; });
      $('voiceLang').addEventListener('change', (e) => { voice.lang = e.target.value; });
      $('voiceRecord').addEventListener('click', voiceStart); $('voiceStop').addEventListener('click', voiceStop);
      $('voiceDiscard').addEventListener('click', () => voiceDiscard());
      $('voiceClear').addEventListener('click', () => { voice.draft = ''; $('voiceText').value = ''; });
      $('voiceCopy').addEventListener('click', async () => { try { await navigator.clipboard.writeText(voice.draft); voice.status = 'Text copied.'; } catch (_) { voice.status = 'Copy failed. Select the text and copy it manually.'; } voicePaint(); });
      $('voiceListen').addEventListener('click', () => {
        const synth = window.speechSynthesis, local = synth?.getVoices().find((v) => v.localService && (voice.lang === 'auto' || v.lang.toLowerCase().startsWith(voice.lang)));
        if (!local) { voice.status = 'No local voice is available on this device.'; voicePaint(); return; }
        synth.cancel(); const speech = new SpeechSynthesisUtterance(voice.draft); speech.voice = local; synth.speak(speech);
      });
      voicePaint();
    }
    document.addEventListener('visibilitychange', () => { if (document.hidden && (voice.pending || voice.recording)) voiceDiscard('Recording discarded because the page was hidden.'); });
    window.addEventListener('pagehide', () => { if (voice.pending || voice.recording) voiceDiscard(); });
