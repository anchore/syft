package noticeenrichment

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func Test_extractCopyrightLines(t *testing.T) {
	text := `MIT License

Copyright (c) Apple Inc.

Permission is hereby granted`
	got := extractCopyrightLines(text)
	require.Equal(t, "Copyright (c) Apple Inc.", got)
}

func Test_extractCopyrightLines_multiple(t *testing.T) {
	text := `Copyright 2020 Foo
Copyright 2021 Bar
Permission is hereby granted`
	got := extractCopyrightLines(text)
	require.Equal(t, "Copyright 2020 Foo\nCopyright 2021 Bar", got)
}

func Test_looksLikeCopyrightLine(t *testing.T) {
	require.True(t, looksLikeCopyrightLine("© Acme"))
	require.False(t, looksLikeCopyrightLine("Permission is hereby granted"))
	require.False(t, looksLikeCopyrightLine("The above copyright notice and this permission notice"))
	require.False(t, looksLikeCopyrightLine("AUTHORS OR COPYRIGHT HOLDERS BE LIABLE"))
}
