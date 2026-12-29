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
	require.Equal(t, "Copyright 2020 Foo; Copyright 2021 Bar", got)
}

func Test_looksLikeCopyrightLine(t *testing.T) {
	require.True(t, looksLikeCopyrightLine("© Acme"))
	require.True(t, looksLikeCopyrightLine("Copyright (c) 2007 Free Software Foundation, Inc."))
	require.False(t, looksLikeCopyrightLine("Permission is hereby granted"))
	require.False(t, looksLikeCopyrightLine("The above copyright notice and this permission notice"))
	require.False(t, looksLikeCopyrightLine("AUTHORS OR COPYRIGHT HOLDERS BE LIABLE"))
	require.False(t, looksLikeCopyrightLine("copyright on the Program, and are irrevocable provided the stated"))
	require.False(t, looksLikeCopyrightLine("copyright holder, and you cure the violation prior to 30 days after"))
}

func Test_extractCopyrightLines_gplBoilerplateExcluded(t *testing.T) {
	text := `Copyright (C) 2007 Free Software Foundation, Inc. <https://fsf.org/>
copyright on the Program, and are irrevocable provided the stated
copyright holder, and you cure the violation prior to 30 days after
Copyright (C) <year>  <name of author>`
	got := extractCopyrightLines(text)
	require.Equal(t, "Copyright (C) 2007 Free Software Foundation, Inc. <https://fsf.org/>; Copyright (C) <year>  <name of author>", got)
}
