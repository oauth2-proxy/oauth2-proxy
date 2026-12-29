package options

import (
	"errors"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Alpha config version", func() {
	// A migrator with three versions, each migration records that it ran
	newMigrator := func() alphaConfigMigrator {
		record := func(name string) alphaConfigMigration {
			return func(config map[string]any) error {
				ran, _ := config["ran"].([]string)
				config["ran"] = append(ran, name)
				return nil
			}
		}

		return alphaConfigMigrator{
			versions: []string{"v1", "v2", "v3"},
			migrations: map[string]alphaConfigMigration{
				"v1": record("v1 to v2"),
				"v2": record("v2 to v3"),
			},
		}
	}

	type migrateTableInput struct {
		config          map[string]any
		expectedVersion string
		expectedRan     []string
		expectedErr     string
	}

	DescribeTable("migrate",
		func(in migrateTableInput) {
			version, err := newMigrator().migrate(in.config)
			if in.expectedErr != "" {
				Expect(err).To(MatchError(in.expectedErr))
				return
			}

			Expect(err).ToNot(HaveOccurred())
			Expect(version).To(Equal(in.expectedVersion))
			Expect(in.config).To(HaveKeyWithValue("version", "v3"))
			if in.expectedRan == nil {
				// Only the version is left, in its canonical spelling
				Expect(in.config).To(HaveLen(1))
			} else {
				Expect(in.config["ran"]).To(Equal(in.expectedRan))
			}
		},
		Entry("without a version runs all migrations", migrateTableInput{
			config:          map[string]any{},
			expectedVersion: "v1",
			expectedRan:     []string{"v1 to v2", "v2 to v3"},
		}),
		Entry("with the oldest version runs all migrations", migrateTableInput{
			config:          map[string]any{"version": "v1"},
			expectedVersion: "v1",
			expectedRan:     []string{"v1 to v2", "v2 to v3"},
		}),
		Entry("with a newer version runs the remaining migrations", migrateTableInput{
			config:          map[string]any{"version": "v2"},
			expectedVersion: "v2",
			expectedRan:     []string{"v2 to v3"},
		}),
		Entry("with the newest version runs no migration", migrateTableInput{
			config:          map[string]any{"version": "v3"},
			expectedVersion: "v3",
		}),
		Entry("with a version key in a different case", migrateTableInput{
			config:          map[string]any{"Version": "v3"},
			expectedVersion: "v3",
		}),
		Entry("with an unknown version", migrateTableInput{
			config:      map[string]any{"version": "v4"},
			expectedErr: `unsupported alpha config version "v4": this version of oauth2-proxy supports v1, v2, v3`,
		}),
		Entry("with the version set more than once", migrateTableInput{
			config:      map[string]any{"version": "v3", "Version": "v3"},
			expectedErr: "alpha config version is set more than once",
		}),
		Entry("with a version that is not a string", migrateTableInput{
			config:      map[string]any{"version": 1},
			expectedErr: "invalid alpha config version 1: must be one of v1, v2, v3",
		}),
	)

	It("returns the error of a failing migration", func() {
		migrator := newMigrator()
		migrator.migrations["v2"] = func(map[string]any) error {
			return errors.New("cannot convert")
		}

		_, err := migrator.migrate(map[string]any{})
		Expect(err).To(MatchError(`could not migrate alpha config from version "v2" to "v3": cannot convert`))
	})

	It("requires a migration for every version but the newest", func() {
		for _, migrator := range []alphaConfigMigrator{newMigrator(), alphaConfigMigrations} {
			Expect(migrator.migrations).To(HaveLen(len(migrator.versions) - 1))
			for _, version := range migrator.versions[:len(migrator.versions)-1] {
				Expect(migrator.migrations).To(HaveKey(version))
			}
		}
	})

	It("works with the newest registered version", func() {
		versions := alphaConfigMigrations.versions
		Expect(versions[len(versions)-1]).To(Equal(AlphaConfigVersion))
	})
})
