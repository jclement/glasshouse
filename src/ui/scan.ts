// Reads QR codes from the camera or from a photo, entirely on this device.
//
// The live camera uses the browser's BarcodeDetector where it exists (fast, native) and the
// bundled jsQR decoder everywhere else; photos always use jsQR. Frames are decoded in memory and
// never stored or sent.

import jsQR from "jsqr";

interface Detector {
  detect(source: CanvasImageSource): Promise<Array<{ rawValue: string }>>;
}

declare global {
  interface Window {
    BarcodeDetector?: new (options: { formats: string[] }) => Detector;
  }
}

const MAX_PHOTO_SIDE = 1800;

function decodeCanvas(canvas: HTMLCanvasElement): string | null {
  const context = canvas.getContext("2d", { willReadFrequently: true });
  if (!context) return null;
  const image = context.getImageData(0, 0, canvas.width, canvas.height);
  return (
    jsQR(image.data, image.width, image.height, { inversionAttempts: "attemptBoth" })?.data ?? null
  );
}

/** Decodes a QR code from a photo file. Returns null if none was found. */
export async function decodePhoto(file: File): Promise<string | null> {
  const bitmap = await createImageBitmap(file);
  const scale = Math.min(1, MAX_PHOTO_SIDE / Math.max(bitmap.width, bitmap.height));
  const canvas = document.createElement("canvas");
  canvas.width = Math.round(bitmap.width * scale);
  canvas.height = Math.round(bitmap.height * scale);
  canvas.getContext("2d")?.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
  bitmap.close();
  return decodeCanvas(canvas);
}

export interface CameraScan {
  stop(): void;
  /** Forget the last code seen, so holding the same QR up again is read again. */
  forget(): void;
}

/**
 * Starts the camera in `video` and calls `onCode` for each distinct QR code seen. The caller
 * decides when to stop; the camera is released on stop(), and at once if `signal` aborts while it
 * is still starting (which can wait a long time on a permission prompt or on playback).
 */
export async function startCamera(
  video: HTMLVideoElement,
  signal: AbortSignal,
  onCode: (text: string) => void,
): Promise<CameraScan> {
  const stream = await navigator.mediaDevices.getUserMedia({
    video: { facingMode: "environment" },
    audio: false,
  });
  const release = () => {
    for (const track of stream.getTracks()) track.stop();
    video.srcObject = null;
  };
  try {
    signal.throwIfAborted();
    video.srcObject = stream;
    const aborted = new Promise<never>((_, reject) => {
      signal.addEventListener("abort", () => reject(signal.reason), { once: true });
    });
    await Promise.race([video.play(), aborted]);
  } catch (error) {
    // Cancelled, or autoplay was refused after permission was granted: release before failing.
    release();
    throw error;
  }

  // Some browsers have the detector but no QR support: it then throws, here or on every frame,
  // and the bundled decoder takes over.
  let detector: Detector | null = null;
  try {
    if (window.BarcodeDetector) detector = new window.BarcodeDetector({ formats: ["qr_code"] });
  } catch {
    detector = null;
  }
  let failures = 0;
  const canvas = document.createElement("canvas");
  let running = true;
  let last = "";

  const tick = async () => {
    if (!running) return;
    try {
      let found: string | null = null;
      if (video.readyState >= 2) {
        if (detector) {
          found = (await detector.detect(video))[0]?.rawValue ?? null;
          failures = 0;
        } else {
          canvas.width = video.videoWidth;
          canvas.height = video.videoHeight;
          canvas.getContext("2d")?.drawImage(video, 0, 0);
          found = decodeCanvas(canvas);
        }
      }
      // Stop may have been pressed while this frame was being decoded.
      if (running && found && found !== last) {
        last = found;
        onCode(found);
      }
    } catch {
      // A failed frame is not an error worth surfacing; the next frame will try again.
      if (detector && ++failures >= 5) detector = null;
    }
    if (running) setTimeout(tick, detector ? 120 : 200);
  };
  void tick();

  return {
    forget() {
      last = "";
    },
    stop() {
      running = false;
      release();
    },
  };
}
