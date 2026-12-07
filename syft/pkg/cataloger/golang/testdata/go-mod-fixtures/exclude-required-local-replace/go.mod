module example.com/demo

go 1.21

require github.com/google/uuid v1.6.0

// the required version is excluded: the requirement is ignored, so the replace has nothing to apply to
exclude github.com/google/uuid v1.6.0

replace github.com/google/uuid => ./local
