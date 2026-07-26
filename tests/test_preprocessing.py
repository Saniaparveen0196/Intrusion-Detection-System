import pytest

from detection.preprocessing import (
    FEATURE_COLUMNS,
    prepare_features
)


def test_feature_schema_has_77_features():
    assert len(FEATURE_COLUMNS) == 77


def test_prepare_features_preserves_column_order():

    feature_dict = {
        column: 0
        for column in FEATURE_COLUMNS
    }

    df = prepare_features(feature_dict)

    assert df.shape == (1, 77)
    assert list(df.columns) == FEATURE_COLUMNS


def test_prepare_features_rejects_missing_feature():

    feature_dict = {
        column: 0
        for column in FEATURE_COLUMNS[:-1]
    }

    with pytest.raises(ValueError, match="Missing required features"):
        prepare_features(feature_dict)


def test_prepare_features_rejects_invalid_input():

    with pytest.raises(
        ValueError,
        match="feature_dict must be a dictionary"
    ):
        prepare_features([])