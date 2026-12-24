"""Downloads the two face models from OpenCV Zoo (about 39 MB) and verifies them."""
import hashlib
import urllib.request
from pathlib import Path

BASE = "https://media.githubusercontent.com/media/opencv/opencv_zoo/main/models/"
MODELS = {
    "face_detection_yunet/face_detection_yunet_2023mar.onnx":
        "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4",
    "face_recognition_sface/face_recognition_sface_2021dec.onnx":
        "0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79",
}


def main():
    folder = Path(__file__).parent / "models"
    folder.mkdir(exist_ok=True)
    for path, expected in MODELS.items():
        target = folder / path.split("/")[1]
        if not target.exists() or hashlib.sha256(target.read_bytes()).hexdigest() != expected:
            print("Downloading", target.name, "...")
            data = urllib.request.urlopen(BASE + path, timeout=300).read()
            if hashlib.sha256(data).hexdigest() != expected:
                raise SystemExit("Download does not match the expected checksum. Nothing saved.")
            target.write_bytes(data)
        print("OK:", target.name)


if __name__ == "__main__":
    main()
