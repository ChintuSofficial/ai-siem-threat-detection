"""Webcam face recognition used as a second sign-in step after the password.

Only numeric face templates are stored, never photos. There is no liveness
check, so a good photo of the user can pass this step.
"""
import base64
import json
from contextlib import closing
from pathlib import Path

import cv2
import numpy as np

from storage import connect

MODELS = Path(__file__).parent / "models"
DETECTOR = MODELS / "face_detection_yunet_2023mar.onnx"
RECOGNISER = MODELS / "face_recognition_sface_2021dec.onnx"
THRESHOLD = 0.363   # cosine similarity recommended by OpenCV for SFace
SAMPLES = 3


def available():
    return DETECTOR.exists() and RECOGNISER.exists()


def embedding(data_url):
    """Turns one webcam picture into a face template. Raises ValueError with a readable message."""
    if not available():
        raise ValueError("Face models are missing. Run: python setup_face_models.py")
    try:
        header, encoded = data_url.split(",", 1)
        image = cv2.imdecode(np.frombuffer(base64.b64decode(encoded), np.uint8), cv2.IMREAD_COLOR)
    except (AttributeError, ValueError, cv2.error):
        image = None
    if image is None or max(image.shape[:2]) > 1920:
        raise ValueError("The picture could not be read.")
    size = (image.shape[1], image.shape[0])
    _, faces = cv2.FaceDetectorYN.create(str(DETECTOR), "", size, 0.9).detect(image)
    if faces is None:
        raise ValueError("No face found. Look at the camera in good light.")
    if len(faces) > 1:
        raise ValueError("More than one face found. Only you should be in view.")
    if faces[0][2] < 80:
        raise ValueError("Move closer to the camera.")
    recogniser = cv2.FaceRecognizerSF.create(str(RECOGNISER), "")
    vector = recogniser.feature(recogniser.alignCrop(image, faces[0])).flatten()
    return (vector / np.linalg.norm(vector)).tolist()


def similarity(a, b):
    return float(np.dot(a, b))


def _db(path):
    db = connect(path)
    db.execute("CREATE TABLE IF NOT EXISTS faces (user_id INTEGER PRIMARY KEY, templates TEXT)")
    return db


def enrol(path, user_id, pictures):
    if len(pictures) != SAMPLES:
        raise ValueError(f"{SAMPLES} pictures are needed.")
    templates = [embedding(p) for p in pictures]
    if any(similarity(templates[0], t) < THRESHOLD for t in templates[1:]):
        raise ValueError("The pictures do not look like the same person. Try again.")
    with closing(_db(path)) as db, db:
        db.execute("INSERT OR REPLACE INTO faces VALUES (?, ?)", (user_id, json.dumps(templates)))


def _templates(path, user_id):
    with closing(_db(path)) as db:
        row = db.execute("SELECT templates FROM faces WHERE user_id = ?", (user_id,)).fetchone()
    return json.loads(row[0]) if row else []


def enrolled(path, user_id):
    return bool(_templates(path, user_id))


def matches(path, user_id, picture):
    probe = embedding(picture)
    return any(similarity(probe, t) >= THRESHOLD for t in _templates(path, user_id))


def remove(path, user_id):
    with closing(_db(path)) as db, db:
        db.execute("DELETE FROM faces WHERE user_id = ?", (user_id,))
