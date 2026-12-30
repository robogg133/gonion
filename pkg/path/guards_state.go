package path

import (
	"math/big"

	"github.com/robogg133/gonion/pkg/common"
)

// Guard sampling uses guard-position weights only, not BEGIN_DIR multipliers.
func samplePublicGuard(sl *Selector, sampled map[[20]byte]bool) (*common.RouterStatus, error) {
	var total big.Int
	var values []value
	for i := range sl.list {
		r := &sl.list[i]
		if sampled[r.NodeID] || !guardValideFunc(*r) || !r.StatusFlags[common.FLAG_RUNNING] || !r.StatusFlags[common.FLAG_VALID] {
			continue
		}
		w := weightedBandwidth(r.BandWidth, guardWeightFunc(r.StatusFlags, sl.weight))
		if w <= 0 {
			continue
		}
		v := value{ptr: r}
		v.wb.SetInt64(w)
		total.Add(&total, &v.wb)
		values = append(values, v)
	}
	return selectRandom(&total, values)
}
