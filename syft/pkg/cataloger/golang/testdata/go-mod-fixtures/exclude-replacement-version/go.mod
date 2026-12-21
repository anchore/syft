module example.com/demo

go 1.21

require github.com/google/uuid v1.5.0

// exclude is matched against required versions only, so the replacement version is kept
exclude github.com/google/uuid v1.6.0

replace github.com/google/uuid v1.5.0 => github.com/google/uuid v1.6.0
