"""
Model Evaluation and Metrics Computation for Network Attack Detection.
Computes multi-class classification metrics including Macro F1, Weighted F1,
class-wise Precision, Recall, F1, Support, and Confusion Matrices.
"""

from typing import Dict, Any, List, Optional
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)


def evaluate_detection_predictions(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: Optional[List[str]] = None
) -> Dict[str, Any]:
    """
    Computes comprehensive evaluation metrics for multi-class detection.

    Args:
        y_true: True ground-truth labels (encoded as integers 0..K-1).
        y_pred: Predicted class labels (encoded as integers 0..K-1).
        class_names: Optional list of human-readable class names aligned with class indices.

    Returns:
        Dictionary containing overall, macro, weighted, class-wise metrics, and confusion matrix.
    """
    y_true = np.asarray(y_true).astype(int)
    y_pred = np.asarray(y_pred).astype(int)

    n_samples = len(y_true)
    accuracy = float(accuracy_score(y_true, y_pred))

    macro_precision = float(precision_score(y_true, y_pred, average="macro", zero_division=0))
    macro_recall = float(recall_score(y_true, y_pred, average="macro", zero_division=0))
    macro_f1 = float(f1_score(y_true, y_pred, average="macro", zero_division=0))

    weighted_precision = float(precision_score(y_true, y_pred, average="weighted", zero_division=0))
    weighted_recall = float(recall_score(y_true, y_pred, average="weighted", zero_division=0))
    weighted_f1 = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))

    # Unique labels to evaluate
    if class_names is not None:
        labels = list(range(len(class_names)))
    else:
        labels = sorted(list(set(y_true) | set(y_pred)))
        class_names = [f"Class_{idx}" for idx in labels]

    # Class-wise metrics
    p_per_class = precision_score(y_true, y_pred, labels=labels, average=None, zero_division=0)
    r_per_class = recall_score(y_true, y_pred, labels=labels, average=None, zero_division=0)
    f1_per_class = f1_score(y_true, y_pred, labels=labels, average=None, zero_division=0)

    cm = confusion_matrix(y_true, y_pred, labels=labels)

    class_wise_metrics = {}
    for idx, cname in enumerate(class_names):
        support = int(np.sum(y_true == idx))
        class_wise_metrics[cname] = {
            "class_index": idx,
            "precision": round(float(p_per_class[idx]), 4),
            "recall": round(float(r_per_class[idx]), 4),
            "f1_score": round(float(f1_per_class[idx]), 4),
            "support": support,
            "predicted_count": int(np.sum(y_pred == idx))
        }

    return {
        "n_samples": n_samples,
        "n_classes": len(labels),
        "accuracy": round(accuracy, 4),
        "macro_precision": round(macro_precision, 4),
        "macro_recall": round(macro_recall, 4),
        "macro_f1": round(macro_f1, 4),
        "weighted_precision": round(weighted_precision, 4),
        "weighted_recall": round(weighted_recall, 4),
        "weighted_f1": round(weighted_f1, 4),
        "class_wise_metrics": class_wise_metrics,
        "confusion_matrix": cm.tolist()
    }


class ModelEvaluator:
    """Evaluates classifier performance and generates diagnostic summaries."""

    def __init__(self, model, class_names: Optional[List[str]] = None):
        self.model = model
        self.class_names = class_names

    def evaluate(self, X_eval, y_eval) -> Dict[str, Any]:
        """Compute comprehensive classification report and validation metrics."""
        y_pred = self.model.predict(X_eval)
        return evaluate_detection_predictions(
            y_true=y_eval,
            y_pred=y_pred,
            class_names=self.class_names
        )

    def generate_confusion_matrix(self, X_eval, y_eval) -> List[List[int]]:
        """Calculate confusion matrix for visualization."""
        y_pred = self.model.predict(X_eval)
        labels = list(range(len(self.class_names))) if self.class_names else None
        return confusion_matrix(y_eval, y_pred, labels=labels).tolist()
