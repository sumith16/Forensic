import hmac
import io
import json
import os
import sys
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import open_clip
import torch
from PIL import Image, UnidentifiedImageError


MODEL_NAME = "ViT-B-32-quickgelu"
PRETRAINED = "openai"
EXPECTED_DIMENSIONS = 512
MAX_IMAGE_BYTES = 10 * 1024 * 1024
Image.MAX_IMAGE_PIXELS = 40_000_000
warnings.simplefilter("error", Image.DecompressionBombWarning)
TOKEN = os.environ.get("IMAGE_EMBEDDING_TOKEN", "")
PORT = int(os.environ.get("IMAGE_EMBEDDING_PORT", "32179"))
DEVICE = os.environ.get(
    "IMAGE_EMBEDDING_DEVICE",
    "cuda" if torch.cuda.is_available() else "cpu",
)

if not TOKEN:
    raise RuntimeError("IMAGE_EMBEDDING_TOKEN is required.")

torch.set_num_threads(max(1, int(os.environ.get("IMAGE_EMBEDDING_THREADS", "2"))))
model, _, preprocess = open_clip.create_model_and_transforms(
    MODEL_NAME,
    pretrained=PRETRAINED,
    device=DEVICE,
)
model.eval()

if model.visual.output_dim != EXPECTED_DIMENSIONS:
    raise RuntimeError(
        f"{MODEL_NAME} produced {model.visual.output_dim} dimensions; "
        f"{EXPECTED_DIMENSIONS} are required."
    )


def send_json(handler, status, payload):
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


class EmbeddingHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("image-embedding-worker: " + (fmt % args) + "\n")

    def do_GET(self):
        if self.path == "/health":
            send_json(self, 200, {"status": "ready", "dimensions": EXPECTED_DIMENSIONS})
            return
        send_json(self, 404, {"error": "Not found."})

    def do_POST(self):
        if self.path != "/embed":
            send_json(self, 404, {"error": "Not found."})
            return
        supplied_token = self.headers.get("X-Image-Embedding-Token", "")
        if not hmac.compare_digest(supplied_token, TOKEN):
            send_json(self, 401, {"error": "Unauthorized."})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            send_json(self, 400, {"error": "Invalid content length."})
            return
        if content_length < 1 or content_length > MAX_IMAGE_BYTES:
            send_json(self, 413, {"error": "Image must be between 1 byte and 10 MB."})
            return

        try:
            image_bytes = self.rfile.read(content_length)
            if len(image_bytes) != content_length:
                send_json(self, 400, {"error": "Incomplete image body."})
                return
            with Image.open(io.BytesIO(image_bytes)) as source:
                if source.format not in {"JPEG", "PNG", "BMP", "WEBP"}:
                    send_json(self, 415, {"error": "Unsupported image format."})
                    return
                image = source.convert("RGB")
            tensor = preprocess(image).unsqueeze(0).to(DEVICE)
            with torch.inference_mode():
                embedding = model.encode_image(tensor)
                embedding = torch.nn.functional.normalize(embedding, p=2, dim=-1)
            values = embedding.squeeze(0).to("cpu", dtype=torch.float32).tolist()
            if len(values) != EXPECTED_DIMENSIONS:
                raise RuntimeError("The image model returned an unexpected embedding size.")
            send_json(self, 200, {
                "model": f"{MODEL_NAME}:{PRETRAINED}",
                "dimensions": EXPECTED_DIMENSIONS,
                "embedding": values,
            })
        except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombWarning, Image.DecompressionBombError):
            send_json(self, 400, {"error": "The image could not be decoded."})
        except Exception:
            sys.stderr.write("image-embedding-worker: inference failed.\n")
            send_json(self, 500, {"error": "Local image inference failed."})


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", PORT), EmbeddingHandler)
    print(
        f"Image embedding worker ready on 127.0.0.1:{PORT} "
        f"({MODEL_NAME}:{PRETRAINED}, {EXPECTED_DIMENSIONS}D).",
        flush=True,
    )
    server.serve_forever()
