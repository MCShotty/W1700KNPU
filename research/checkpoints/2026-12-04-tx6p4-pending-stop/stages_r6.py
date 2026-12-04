"""Branch only after the selected r6 RRO function has preserved all hardware-owned credits."""
from r6_cohort import R6,c,need
import stages_r5


class Start(stages_r5.Start):
    radio=R6
    series='r6'
    packet_modes=('forced','l1','busy','irq')

    def rpc(self,serial,packet):
        if self.stage=='v2-after':
            a=c.g.words(packet)
            need(serial==self.wire.pos+1 and serial in (341,342) and a[:6]==(63,0,0x3243514e,2,80,3),
                 'Unexpected post-stop report')
            return self.original_wire(serial,packet)
        return super().rpc(serial,packet)


def exercise(h,w,wire,out,trial):Start(h,w,wire,out,trial).run()
